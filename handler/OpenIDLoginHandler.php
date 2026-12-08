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
use APP\plugins\generic\openid\classes\ContextData;
use APP\plugins\generic\openid\OpenIDPlugin;
use APP\template\TemplateManager;
use Illuminate\Support\Facades\Http;
use PKP\config\Config;
use PKP\core\PKPApplication;
use PKP\core\PKPRequest;
use PKP\facades\Locale;
use PKP\form\validation\FormValidatorAltcha;
use PKP\orcid\OrcidManager;
use PKP\pages\login\LoginHandler;
use PKP\security\Validation;
use Throwable;

class OpenIDLoginHandler extends LoginHandler
{
	public function __construct(protected OpenIDPlugin $plugin)
	{
		parent::__construct();
	}

	/**
	 * The application this release targets has no hooks on the core login page, so
	 * the plugin renders its own: provider buttons, SSO errors and, where the setting
	 * allows it, the local password form.
	 *
	 * On an invalid configuration the page still offers the local form, so that a
	 * misconfigured provider cannot lock everyone out.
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

		if (Validation::isLoggedIn()) {
			$request->redirect($contextData->getPath(), 'index');

			return false;
		}

		$settings = OpenIDPlugin::getOpenIDSettings($this->plugin, $contextData->getId());
		$templateMgr = TemplateManager::getManager($request);

		if ($settings) {
			if ($this->handleSingleProviderLogin($settings['provider'] ?? [], $settings, $request)) {
				return false;
			}

			$linkList = self::generateProviderLinks(
				$this->plugin,
				$settings['provider'] ?? [],
				$request,
				$templateMgr,
				(bool) ($settings['legacyRegister'] ?? false)
			);

			if (!empty($linkList)) {
				$templateMgr->assign([
					'linkList' => $linkList,
					'openIDImageURL' => $request->getBaseUrl() . '/' . $this->plugin->getPluginPath() . '/images/',
				]);
				$this->handleErrors($templateMgr, $request, $contextData);
				$this->handleLegacyLogin($templateMgr, $request, $settings);

				return $templateMgr->display($this->plugin->getTemplateResource('openidLogin.tpl'));
			}
		}

		$templateMgr->assign([
			'openidError' => true,
			'errorMsg' => 'plugins.generic.openid.settings.error',
		]);
		$this->_enableLegacyLogin($templateMgr, $request);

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
	 * Registration goes through the provider, so the core form is replaced by the
	 * plugin's own login page.
	 */
	function register(array $args, Request $request)
	{
		return $this->index($args, $request);
	}

	/**
	 * Used if the legacy login is activated via plugin settings, or if an error
	 * occurred during the auth process, so that a manager can still sign in.
	 */
	private function _enableLegacyLogin(TemplateManager $templateMgr, Request $request): void
	{
		$loginUrl = $request->url(null, 'login', 'signIn');

		if (Config::getVar('security', 'force_login_ssl')) {
			$loginUrl = preg_replace('/^http:/', 'https:', $loginUrl);
		}

		$templateMgr->assign([
			'loginMessage' => htmlspecialchars($request->getUserVar('loginMessage') ?? '', ENT_QUOTES, 'UTF-8'),
			'username' => htmlspecialchars($request->getSession()->get('username') ?? '', ENT_QUOTES, 'UTF-8'),
			'remember' => htmlspecialchars($request->getUserVar('remember') ?? '', ENT_QUOTES, 'UTF-8'),
			'source' => htmlspecialchars($request->getUserVar('source') ?? '', ENT_QUOTES, 'UTF-8'),
			'showRemember' => Config::getVar('general', 'session_lifetime') > 0,
			'legacyLogin' => true,
			'loginUrl' => $loginUrl,
		]);

		// This page serves the local password form in place of the core login page,
		// so it has to carry the same spam blockers. The posted credentials still go
		// to login/signIn, which validates both, so only the widgets belong here.
		if (Config::getVar('captcha', 'recaptcha') && Config::getVar('captcha', 'captcha_on_login')) {
			$templateMgr->assign('recaptchaPublicKey', Config::getVar('captcha', 'recaptcha_public_key'));
		}

		if (Config::getVar('captcha', 'altcha') && Config::getVar('captcha', 'altcha_on_login')) {
			FormValidatorAltcha::addAltchaJavascript($templateMgr);
			FormValidatorAltcha::insertFormChallenge($templateMgr);
		}
	}

	private function isSSLRequired(Request $request): bool
	{
		return Config::getVar('security', 'force_login_ssl') && $request->getProtocol() != 'https';
	}

	private function handleErrors(TemplateManager $templateMgr, Request $request, ContextData $contextData): void
	{
		$ssoError = $request->getUserVar('sso_error');

		if (!$ssoError) {
			return;
		}

		self::setSSOErrorMessages(
			$ssoError,
			htmlspecialchars($request->getUserVar('sso_error_msg') ?? '', ENT_QUOTES, 'UTF-8'),
			$templateMgr,
			$contextData
		);
	}

	private function handleLegacyLogin(TemplateManager $templateMgr, Request $request, array $settings): void
	{
		if ($settings['legacyLogin'] ?? false) {
			$this->_enableLegacyLogin($templateMgr, $request);
		}
	}

	/**
	 * Registers the reCAPTCHA script for the legacyLogin context, which core does not cover.
	 */
	private function addRecaptchaScript(PKPRequest $request): void
	{
		if (!Config::getVar('captcha', 'recaptcha') || !Config::getVar('captcha', 'captcha_on_login')) {
			return;
		}

		TemplateManager::getManager($request)->addJavaScript(
			'recaptcha',
			'https://www.recaptcha.net/recaptcha/api.js?hl=' . Locale::getLocale(),
			['contexts' => ['frontend-login-legacyLogin']]
		);
	}

	/**
	 * Overwrites default signOut.
	 * Performs logout and if logoutUrl is provided (e.g. Apple doesn't provide this url) it redirects to the oauth logout to delete session and tokens.
	 */
	function signOut($args, $request)
	{
		if (!Validation::isLoggedIn()) {
			$request->redirect(null, 'index');
			return;
		}

		$contextData = OpenIDPlugin::getContextData($request);

		$contextId = $contextData->getId();

		$settings = OpenIDPlugin::getOpenIDSettings($this->plugin, $contextId);

		$user = $request->getUser() ? Repo::user()->get($request->getUser()->getId()) : null;

		if ($user) {
			$lastProviderValue = $user->getData(OpenIDPlugin::USER_OPENID_LAST_PROVIDER_SETTING);

			if ($lastProviderValue) {
				$user->setData(OpenIDPlugin::USER_OPENID_LAST_PROVIDER_SETTING, null);
				Repo::user()->edit($user);
			}
		}

		$tokenEncrypted = $request->getSession()->get(OpenIDPlugin::ID_TOKEN_NAME);
		$token = OpenIDPlugin::encryptOrDecrypt($this->plugin, $contextId, $tokenEncrypted, false);

		Validation::logout();

		if ($settings && isset($lastProviderValue)) {
			$providerSettings = $settings['provider'][$lastProviderValue] ?? [];
			if (!empty($providerSettings['logoutUrl'])) {
				$this->redirectToProviderLogout($request, $providerSettings, $contextData->getPath(), $token);
				return;
			}
		}

		$request->redirect($contextData->getPath(), 'index');
	}

	/**
	 * Sets user friendly error messages, which are thrown during the OpenID auth process.
	 */
	public static function setSSOErrorMessages(string $ssoError, string $reason, TemplateManager $templateMgr, ContextData $contextData): void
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


	private function handleSingleProviderLogin(array $providerList, array $settings, Request $request): bool
	{
		$legacyLogin = $settings['legacyLogin'] ?? false;
		$legacyRegister = $settings['legacyRegister'] ?? false;

		if (count($providerList) == 1 && !$legacyLogin && !$legacyRegister) {
			$providerSettings = reset($providerList);

			if (!empty($providerSettings['authUrl']) && !empty($providerSettings['clientId'])) {
				$this->redirectToProviderAuth($providerSettings, $request, (string) key($providerList));

				return true;
			}
		}

		return false;
	}

	private function redirectToProviderAuth(array $providerSettings, Request $request, string $providerName): void
	{
		$redirectUri = self::generateRedirectUri($this->plugin, $request, $providerName);
		$redirectUrl = self::generateAuthorizationUrl($providerSettings, $redirectUri, $providerName, $request);

		$request->redirectUrl($redirectUrl);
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

	public static function generateProviderLinks(
		OpenIDPlugin $plugin,
		array $providerList,
		PKPRequest $request,
		TemplateManager $templateMgr,
		bool $includeLegacyRegister = false
	): array {
		$router = $request->getRouter();
		$linkList = [];

		foreach ($providerList as $provider => $settings) {
			if (!empty($settings['authUrl']) && !empty($settings['clientId'])) {
				$redirectUri = self::generateRedirectUri($plugin, $request, (string) $provider);
				$linkList[$provider] = self::generateAuthorizationUrl($settings, $redirectUri, (string) $provider, $request);
				self::handleCustomProvider($provider, $settings, $templateMgr);
			}
		}

		if ($includeLegacyRegister && !empty($linkList)) {
			$linkList['legacyRegister'] = $router->url($request, null, 'user', 'registerUser');
		}

		return $linkList;
	}

	public static function generateRedirectUri(OpenIDPlugin $plugin, PKPRequest $request, string $providerName): string
	{
		return $request->getDispatcher()->url(
			$request,
			PKPApplication::ROUTE_PAGE,
			newContext: $plugin->isEnabledSitewide() ? 'index' : OpenIDPlugin::getContextData($request)->getPath(),
			handler: 'openid',
			op: 'doAuthentication',
			params: ['provider' => $providerName],
			urlLocaleForPage: '',
		);
	}

	public static function generateAuthorizationUrl(array $providerSettings, string $redirectUri, string $providerName, PKPRequest $request): string
	{
		$state = bin2hex(random_bytes(16));
		$nonce = bin2hex(random_bytes(16));
		$codeVerifier = self::base64UrlEncode(random_bytes(64));

		$session = $request->getSession();
		$pending = $session->get(OpenIDPlugin::SESSION_AUTH_REQUEST);
		$pending = is_array($pending) ? $pending : [];

		$pending[$providerName] = [
			'state' => $state,
			'nonce' => $nonce,
			'codeVerifier' => $codeVerifier,
			'redirectUri' => $redirectUri,
		];

		$session->put(OpenIDPlugin::SESSION_AUTH_REQUEST, $pending);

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
		$scope = 'openid profile email';

		if ($providerName === OpenIDPlugin::PROVIDER_ORCID) {
			$scope .= ' ' . OrcidManager::ORCID_API_SCOPE_PUBLIC;
		}

		return $scope;
	}

	private static function base64UrlEncode(string $bytes): string
	{
		return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
	}

	private static function handleCustomProvider(string $provider, array $settings, TemplateManager $templateMgr): void
	{
		if ($provider == OpenIDPlugin::PROVIDER_CUSTOM) {
			$customBtnTxt = htmlspecialchars($settings['btnTxt'][Locale::getLocale()] ?? '', ENT_QUOTES, 'UTF-8');
			$templateMgr->assign([
				'customBtnImg' => $settings['btnImg'] ?? null,
				'customBtnTxt' => $customBtnTxt
			]);
		}
	}

}
