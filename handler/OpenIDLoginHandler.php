<?php

/**
 * @file handler/OpenIDLoginHandler.php
 *
 * Copyright (c) 2020 Leibniz Institute for Psychology Information (https://leibniz-psychology.org/)
 * Copyright (c) 2024 Simon Fraser University
 * Copyright (c) 2024 John Willinsky
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class OpenIDLoginHandler
 *
 * @brief Handler to overwrite default OJS/OMP/OPS login and registration
 */

namespace APP\plugins\generic\openid\handler;

use APP\core\Request;
use APP\facades\Repo;
use APP\handler\Handler;
use APP\plugins\generic\openid\classes\ContextData;
use APP\plugins\generic\openid\OpenIDPlugin;
use APP\template\TemplateManager;
use Illuminate\Support\Facades\Http;
use PKP\config\Config;
use PKP\facades\Locale;
use PKP\security\Validation;
use Throwable;
use PKP\session\SessionManager;

class OpenIDLoginHandler extends Handler
{
	public function __construct(protected OpenIDPlugin $plugin)
	{
	}

	/**
	 * This function overwrites the default login.
	 * There a 2 different workflows implemented:
	 * - If only one OpenID provider is configured and legacy login is disabled, the user is automatically redirected to the sign-in page of that provider.
	 * - If more than one provider is configured, a login page is shown within the OJS/OMP/OPS and the user can select his preferred OpenID provider for login/registration.
	 *
	 * In case of an error or incorrect configuration, a link to the default login page is provided to prevent a complete system lockout.
	 *
	 * @see PKPHandler::index($args, $request)
	 */
	function index($args, $request)
	{
		$this->setupTemplate($request);

		if ($this->isSSLRequired($request)) {
			$request->redirectSSL();
		}

		$contextData = OpenIDPlugin::getContextData($request);
		$contextPath = $contextData ? $contextData->getPath() : null;

		if (Validation::isLoggedIn()) {
			$request->redirect($contextPath, 'index');
			return false;
		}
		
		$contextId = $contextData->getId();

		$settings = OpenIDPlugin::getOpenIDSettings($this->plugin, $contextId);

		$templateMgr = TemplateManager::getManager($request);

		if ($settings) {
			$providerList = $settings['provider'] ?? [];

			if ($this->handleSingleProviderLogin($providerList, $settings, $request)) {
				return false;
			}

			$linkList = $this->generateProviderLinks($providerList, $request);

			if ($settings['legacyRegister'] ?? false) {
				$linkList['legacyRegister'] = $request->getRouter()->url($request, null, "user", "registerUser");
			}

			if (!empty($linkList)) {
				$templateMgr->assign('linkList', $linkList);
				$this->handleErrors($templateMgr, $request, $contextData);
				$this->handleLegacyLogin($templateMgr, $request, $settings);

				return $templateMgr->display($this->plugin->getTemplateResource('openidLogin.tpl'));
			}
		}

		// Invalid Configuration
		$templateMgr->assign([
			'openidError' => true,
			'errorMsg' => 'plugins.generic.openid.settings.error'
		]);

		return $templateMgr->display($this->plugin->getTemplateResource('openidLogin.tpl'));
	}

	/**
	 * Used for legacy login in case of errors or other bad things.
	 */
	function legacyLogin(array $args, Request $request)
	{
		$this->addRecaptchaScript($request);

		$templateMgr = TemplateManager::getManager($request);
		$this->_enableLegacyLogin($templateMgr, $request);
		$templateMgr->assign('disableUserReg', true);

		return $templateMgr->display('frontend/pages/userLogin.tpl');
	}

	/**
	 * Overwrites the default registration, because it is not needed anymore.
	 * User registration is done via OpenID provider.
	 */
	function register(array $args, Request $request)
	{
		$this->index($args, $request);
	}

	/**
	 * Overwrites default signOut.
	 * Performs logout and if logoutUrl is provided (e.g. Apple doesn't provide this url) it redirects to the oauth logout to delete session and tokens.
	 */
	function signOut(array $args, Request $request)
	{
		if (!Validation::isLoggedIn()) {
			$request->redirect(null, 'index');
			return;
		}

		$contextData = OpenIDPlugin::getContextData($request);

		$contextId = $contextData->getId();
		$contextPath = $context ? $context->getPath() : null;

		$settings = OpenIDPlugin::getOpenIDSettings($this->plugin, $contextId);

		$user = $request->getUser() ? Repo::user()->get($request->getUser()->getId()) : null;

		if ($user) {
			$lastProviderValue = $user->getData(OpenIDPlugin::USER_OPENID_LAST_PROVIDER_SETTING);

			if ($lastProviderValue) {
				$user->setData(OpenIDPlugin::USER_OPENID_LAST_PROVIDER_SETTING, null);
				Repo::user()->edit($user);
			}
		}

		$tokenEncrypted = $request->getSession()->getSessionVar(OpenIDPlugin::ID_TOKEN_NAME);
		$token = OpenIDPlugin::encryptOrDecrypt($this->plugin, $contextId, $tokenEncrypted, false);

		Validation::logout();

		if ($settings && isset($lastProviderValue)) {
			$providerSettings = $settings['provider'][$lastProviderValue] ?? [];
			if (!empty($providerSettings['logoutUrl'])) {
				$this->redirectToProviderLogout($request, $providerSettings, $contextData->getPath(), $token);
				return;
			}
		}

		$request->redirect($contextPath, 'index');
	}

	/**
	 * Sets user friendly error messages, which are thrown during the OpenID auth process.
	 */
	private function _setSSOErrorMessages(string $ssoError, string $reason, TemplateManager $templateMgr, ContextData $contextData): void
	{
		$templateMgr->assign('openidError', true);
		
		$errorMessages = [
			OpenIDPlugin::SSO_ERROR_CONNECT_DATA => 'plugins.generic.openid.error.openid.connect.desc.data',
			OpenIDPlugin::SSO_ERROR_CONNECT_KEY => 'plugins.generic.openid.error.openid.connect.desc.key',
			OpenIDPlugin::SSO_ERROR_CERTIFICATION => 'plugins.generic.openid.error.openid.cert.desc',
			OpenIDPlugin::SSO_ERROR_USER_DISABLED => 'plugins.generic.openid.error.openid.disabled.' . (empty($reason) ? 'without' : 'with'),
			OpenIDPlugin::SSO_ERROR_API_RETURNED => 'plugins.generic.openid.error.openid.api.returned'
		];

		$templateMgr->assign('errorMsg', $errorMessages[$ssoError] ?? '');
		if (in_array($ssoError, [OpenIDPlugin::SSO_ERROR_USER_DISABLED, OpenIDPlugin::SSO_ERROR_API_RETURNED])) {
			$templateMgr->assign('reason', $reason);
			if ($ssoError == OpenIDPlugin::SSO_ERROR_USER_DISABLED) {
				$templateMgr->assign('accountDisabled', true);
			}
		}

		$templateMgr->assign('supportEmail', $contextData->getSupportEmail());
	}

	/**
	 * This function is used
	 *  - if the legacy login is activated via plugin settings,
	 *  - or an error occurred during the Auth process to ensure that the Journal Manager can log in.
	 */
	private function _enableLegacyLogin(TemplateManager $templateMgr, Request $request)
	{
		$loginUrl = $request->url(null, 'login', 'signIn');

		if (Config::getVar('security', 'force_login_ssl')) {
			$loginUrl = preg_replace('/^http:/', 'https:', $loginUrl);
		}

		// Apply htmlspecialchars to encode special characters
		$loginMessage = htmlspecialchars($request->getUserVar('loginMessage'), ENT_QUOTES, 'UTF-8');
		$username = htmlspecialchars($request->getSession()->getSessionVar('username'), ENT_QUOTES, 'UTF-8');
		$remember = htmlspecialchars($request->getUserVar('remember'), ENT_QUOTES, 'UTF-8');
		$source = htmlspecialchars($request->getUserVar('source'), ENT_QUOTES, 'UTF-8');

		$templateMgr->assign([
			'loginMessage' => $loginMessage,
			'username' => $username,
			'remember' => $remember,
			'source' => $source,
			'showRemember' => Config::getVar('general', 'session_lifetime') > 0,
			'legacyLogin' => true,
			'loginUrl' => $loginUrl,
		]);
	}

	private function isSSLRequired(Request $request): bool
	{
		return Config::getVar('security', 'force_login_ssl') && $request->getProtocol() != 'https';
	}

	private function handleSingleProviderLogin(array $providerList, array $settings, Request $request): bool
	{
		$legacyLogin = $settings['legacyLogin'] ?? false;
		$legacyRegister = $settings['legacyRegister'] ?? false;

		if (count($providerList) == 1 && !$legacyLogin && !$legacyRegister) {
			$providerSettings = $providerList[0];
			if (!empty($providerSettings['authUrl']) && !empty($providerSettings['clientId'])) {
				$this->redirectToProviderAuth($providerSettings, $request, key($providerList));
				return true;
			}
		}
		return false;
	}

	private function redirectToProviderAuth(array $providerSettings, Request $request, string $providerName): void
	{
		$router = $request->getRouter();
		$redirectUri = $router->url($request, null, 'openid', 'doAuthentication', null, ['provider' => $providerName]);

		if ($this->plugin->isEnabledSitewide()) {
			$redirectUri = $router->url($request, 'index', 'openid', 'doAuthentication', null, ['provider' => $providerName]);
		}

		$request->redirectUrl(self::generateAuthorizationUrl($providerSettings, $redirectUri, $providerName));
	}

	private function redirectToProviderLogout(Request $request, array $providerSettings, ?string $contextPath, ?string $token = null): void
	{
		$router = $request->getRouter();
		$redirectUrl = $router->url($request, $contextPath, "index");

		if ($this->plugin->isEnabledSitewide()) {
			$redirectUrl = $request->url('index');
		}

		$logoutUrl = $providerSettings['logoutUrl']
			. '?client_id=' . urlencode($providerSettings['clientId'])
			. '&post_logout_redirect_uri=' . urlencode($redirectUrl);

		if (isset($token) && $this->isTokenValid($token, $providerSettings)) {
			$logoutUrl = $logoutUrl. '&id_token_hint=' . urlencode($token);
		}

		$request->redirectUrl($logoutUrl);
	}

	/**
	 * Registers the reCAPTCHA script for the legacyLogin context, which core does not cover.
	 */
	private function addRecaptchaScript(Request $request): void
	{
		if (!Config::getVar('captcha', 'recaptcha') || !Config::getVar('captcha', 'captcha_on_login')) {
			return;
		}

		$templateMgr = TemplateManager::getManager($request);

		// The core assigns this in LoginHandler::index(); this page is rendered by the
		// plugin, so without it userLogin.tpl leaves the widget out and the check is moot.
		$templateMgr->assign('recaptchaPublicKey', Config::getVar('captcha', 'recaptcha_public_key'));

		$templateMgr->addJavaScript(
			'recaptcha',
			'https://www.recaptcha.net/recaptcha/api.js?hl=' . Locale::getLocale(),
			['contexts' => ['frontend-login-legacyLogin']]
		);
	}

	private function isTokenValid(string $token, array $providerSettings): ?bool 
	{
		$introspectionUrl = $providerSettings['introspectionUrl'] ?? null;

		if (!$introspectionUrl) {
			return null;
		}

		$clientId = $providerSettings['clientId'] ?? '';
		$clientSecret = $providerSettings['clientSecret'] ?? '';

		try {
			$response = Http::asForm()->post($introspectionUrl, [
				'token' => $token,
				'client_id' => $clientId,
				'client_secret' => $clientSecret,
			]);

			$data = $response->json();
		} catch (Throwable $e) {
			// The local session is already destroyed by the time we get here, so
			// a provider that cannot be reached - maintenance, egress rules, DNS -
			// must not turn signing out into an error page. Without the hint the
			// provider just asks the user to confirm the sign-out itself.
			error_log($this->plugin->getName() . ' - token introspection failed on sign-out: ' . $e->getMessage());

			return null;
		}

		return isset($data['active']) && $data['active']; // Returns true if valid, false otherwise
	}

	/**
	 * Build the authorization request URL and remember its state, nonce and verifier.
	 */
	public static function generateAuthorizationUrl(array $providerSettings, string $redirectUri, string $providerName): string
	{
		$state = bin2hex(random_bytes(16));
		$nonce = bin2hex(random_bytes(16));
		$codeVerifier = self::base64UrlEncode(random_bytes(64));

		$session = SessionManager::getManager()->getUserSession();
		$pending = $session->getSessionVar(OpenIDPlugin::SESSION_AUTH_REQUEST);
		$pending = is_array($pending) ? $pending : [];

		$pending[$providerName] = [
			'state' => $state,
			'nonce' => $nonce,
			'codeVerifier' => $codeVerifier,
			'redirectUri' => $redirectUri,
		];

		$session->setSessionVar(OpenIDPlugin::SESSION_AUTH_REQUEST, $pending);

		return $providerSettings['authUrl'] . '?' . http_build_query([
			'client_id' => $providerSettings['clientId'],
			'response_type' => 'code',
			'scope' => self::generateScope($providerName),
			'redirect_uri' => $redirectUri,
			'state' => $state,
			'nonce' => $nonce,
			'code_challenge' => self::base64UrlEncode(hash('sha256', $codeVerifier, true)),
			'code_challenge_method' => 'S256',
		]);
	}

	private static function generateScope(string $providerName): string
	{
		return $providerName === OpenIDPlugin::PROVIDER_ORCID ? 'openid' : 'openid profile email';
	}

	private static function base64UrlEncode(string $value): string
	{
		return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
	}

	private function generateProviderLinks(array $providerList, Request $request): array
	{
		$router = $request->getRouter();
		$linkList = [];

		foreach ($providerList as $provider => $settings) {
			if (!empty($settings['authUrl']) && !empty($settings['clientId'])) {
				$redirectUri = $router->url($request, null, 'openid', 'doAuthentication', null, ['provider' => $provider]);

				if ($this->plugin->isEnabledSitewide()) {
					$redirectUri = $router->url($request, 'index', 'openid', 'doAuthentication', null, ['provider' => $provider]);
				}

				$linkList[$provider] = self::generateAuthorizationUrl($settings, $redirectUri, (string) $provider);
				$this->handleCustomProvider($provider, $settings, TemplateManager::getManager($request));
			}
		}
		return $linkList;
	}

	private function handleCustomProvider(string $provider, array $settings, TemplateManager $templateMgr): void
	{
		if ($provider == OpenIDPlugin::PROVIDER_CUSTOM) {
			$customBtnTxt = htmlspecialchars($settings['btnTxt'][Locale::getLocale()] ?? '', ENT_QUOTES, 'UTF-8');
			$templateMgr->assign([
				'customBtnImg' => $settings['btnImg'] ?? null,
				'customBtnTxt' => $customBtnTxt
			]);
		}
	}

	private function handleErrors(TemplateManager $templateMgr, Request $request, ContextData $contextData): void
	{
		$ssoError = $request->getUserVar('sso_error');
		$reason = htmlspecialchars($request->getUserVar('sso_error_msg') ?? '', ENT_QUOTES, 'UTF-8');

		if ($ssoError) {
			$this->_setSSOErrorMessages($ssoError, $reason, $templateMgr, $contextData);
		}
	}

	private function handleLegacyLogin(TemplateManager $templateMgr, Request $request, array $settings): void
	{
		if ($settings['legacyLogin'] ?? false) {
			$this->_enableLegacyLogin($templateMgr, $request);
		}
	}
}
