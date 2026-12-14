<?php

/**
 * @file handler/OpenIDHandler.php
 *
 * Copyright (c) 2020 Leibniz Institute for Psychology Information (https://leibniz-psychology.org/)
 * Copyright (c) 2024 Simon Fraser University
 * Copyright (c) 2024 John Willinsky
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class OpenIDHandler
 *
 * @brief Handler for OpenID workflow:
 *  - receive auth-code
 *  - perform auth-code -> token exchange
 *  - token validation via server certificate
 *  - extract user details
 *  - register new accounts
 *  - connect existing accounts
 */

namespace APP\plugins\generic\openid\handler;

use APP\core\Application;
use APP\core\Request;
use APP\handler\Handler;
use APP\notification\NotificationManager;
use APP\plugins\generic\openid\classes\ContextData;
use APP\plugins\generic\openid\classes\UserClaims;
use APP\plugins\generic\openid\forms\OpenIDStep2Form;
use APP\plugins\generic\openid\OpenIDPlugin;
use APP\template\TemplateManager;
use Exception;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use GuzzleHttp\Exception\GuzzleException;
use PKP\config\Config;
use PKP\notification\Notification;
use APP\facades\Repo;
use PKP\security\Role;
use PKP\security\Validation;
use PKP\user\Collector;
use PKP\user\User;

class OpenIDHandler extends Handler
{
	/**
	 * Constructor
	 */
	public function __construct(protected OpenIDPlugin $plugin)
	{
	}

	public function authorize($request, &$args, $roleAssignments)
	{
		$this->setEnforceRestrictedSite(false);
		return parent::authorize($request, $args, $roleAssignments);
	}

	/**
	 * This function is called via OpenID provider redirect URL.
	 *
	 * If no user was found with the provided OpenID identifier a second step is called to connect a local account with the OpenID account, or to register a
	 * new OJS account. It is possible for a user to connect his/her OJS account to more than one OpenID provider.
	 *
	 * If the OJS account is disabled or in case of errors/exceptions the user is redirect to the sign in page and some errors will be displayed.
	 *
	 * @param $args
	 * @param $request
	 * @return bool|void|string
	 */
	function doAuthentication($args, $request, $provider = null)
	{
		$selectedProvider = $request->getUserVar('provider');

		$contextData = OpenIDPlugin::getContextData($request);

		$contextId = $contextData->getId();
		$contextPath = $contextData->getPath();

		$settings = OpenIDPlugin::getOpenIDSettings($this->plugin, $contextId);

		if (!isset($settings['provider'][$selectedProvider])) {
			return $this->handleSSOError($request, $contextPath, OpenIDPlugin::SSO_ERROR_CONNECT_DATA);
		}

		$providerSettings = OpenIDPlugin::ensureIssuer(
			$this->plugin,
			$contextId,
			$selectedProvider,
			$settings['provider'][$selectedProvider]
		);

		$session = $request->getSession();
		$pending = $session->get(OpenIDPlugin::SESSION_AUTH_REQUEST);
		$pending = is_array($pending) ? $pending : [];
		$authRequest = $pending[$selectedProvider] ?? null;

		unset($pending[$selectedProvider]);
		$session->put(OpenIDPlugin::SESSION_AUTH_REQUEST, $pending);

		if (!is_array($authRequest)
			|| !is_string($request->getUserVar('state'))
			|| !hash_equals((string) $authRequest['state'], (string) $request->getUserVar('state'))) {
			error_log($this->plugin->getName() . ' - authorization state did not match the session');

			return $this->handleSSOError($request, $contextPath, OpenIDPlugin::SSO_ERROR_CONNECT_DATA);
		}

		// Only a caller that matched the session state may see a provider error.
		$error = $request->getUserVar('error');

		if ($error) {
			$errorDescription = $request->getUserVar('error_description');

			return $this->handleSSOError($request, $contextPath, OpenIDPlugin::SSO_ERROR_API_RETURNED, "{$selectedProvider}: ($error) \"$errorDescription\"");
		}

		$token = $this->getTokenViaAuthCode(
			$providerSettings,
			$request->getUserVar('code'),
			$authRequest['redirectUri'],
			$authRequest['codeVerifier']
		);

		if (!$token) {
			return $this->handleSSOError($request, $contextPath, OpenIDPlugin::SSO_ERROR_CONNECT_KEY);
		}

		$userClaims = $this->getCompleteClaims($providerSettings, $token, $authRequest['nonce']);

		if (!$userClaims || $userClaims->isEmpty()) {
			return $this->handleSSOError($request, $contextPath, OpenIDPlugin::SSO_ERROR_CERTIFICATION);
		}

		$session = $request->getSession();
		
		$user = $this->getUserViaProviderId($userClaims->id, $selectedProvider);

		if (!$user) {
			$session->put(OpenIDPlugin::ID_TOKEN_NAME, OpenIDPlugin::encryptOrDecrypt($this->plugin, $contextId, $token[OpenIDPlugin::ID_TOKEN_NAME]));

			// The identity stays on the server, the form only collects the account details
			$session->put(OpenIDPlugin::SESSION_PENDING_LINK, [
				'provider' => $selectedProvider,
				'id' => $userClaims->id,
				// Kept so that Step 2 can put the provider's own value back over
				// anything posted for a field the provider manages. The form is
				// rebuilt from scratch on the POST, so without this the server has
				// nothing to compare the submitted values against.
				'claims' => [
					'givenName' => $userClaims->givenName,
					'familyName' => $userClaims->familyName,
					'email' => $userClaims->email,
				],
			]);

			$regForm = new OpenIDStep2Form($this->plugin, $selectedProvider, $userClaims);
			$regForm->initData();
			return $regForm->fetch($request, null, true);
		}

		$reason = null;
		if ($user->getDisabled()) {
			$reason = $user->getDisabledReason();
			return $this->handleSSOError($request, $contextPath, OpenIDPlugin::SSO_ERROR_USER_DISABLED, $reason);
		}

		self::updateUserDetails($this->plugin, $userClaims, $user, $contextData, $selectedProvider, true);

		Validation::registerUserSession($user, $reason);

		$session->put(OpenIDPlugin::ID_TOKEN_NAME, OpenIDPlugin::encryptOrDecrypt($this->plugin, $contextId, $token[OpenIDPlugin::ID_TOKEN_NAME]));

		if ($user->hasRole(
			[
				Role::ROLE_ID_SITE_ADMIN, 
				Role::ROLE_ID_MANAGER, 
				Role::ROLE_ID_SUB_EDITOR, 
				Role::ROLE_ID_AUTHOR, 
				Role::ROLE_ID_REVIEWER, 
				Role::ROLE_ID_ASSISTANT
			],
			$contextId
		)) {
			return $request->redirect($contextPath, 'submissions', null, $args);
		} else {
			return $request->redirect($contextPath, 'user', 'profile', $args);
		}
	}

	/**
	 * Step2 POST (Form submit) function.
	 * OpenIDStep2Form is used to handle form initialization, validation and persistence.
	 */
	function registerOrConnect(array $args, Request $request)
	{
		if (Validation::isLoggedIn()) {
			$this->setupTemplate($request);
			$templateMgr = TemplateManager::getManager($request);
			$templateMgr->assign('pageTitle', 'user.login.registrationComplete');
			$templateMgr->display('frontend/pages/userRegisterComplete.tpl');
			return;
		}

		$contextPath = OpenIDPlugin::getContextData($request)->getPath();

		if (!$request->isPost()) {
			return $request->redirect($contextPath, 'login');
		}

		if (!is_array($request->getSession()->get(OpenIDPlugin::SESSION_PENDING_LINK))) {
			return $request->redirect($contextPath, 'login');
		}

		$regForm = new OpenIDStep2Form($this->plugin);
		$regForm->readInputData();
		if (!$regForm->validate()) {
			return $regForm->display($request);
		}

		if ($regForm->execute()) {
			return $request->redirect($contextPath, 'openid', 'registerOrConnect');
		}

		$regForm->addError('', __('plugins.generic.openid.form.error.invalid'));
		$regForm->display($request);
	}

	public static function updateUserDetails(
		OpenIDPlugin $plugin,
		?UserClaims $claims,
		User $user,
		ContextData $contextData,
		string $selectedProvider,
		bool $setProviderId = false,
		bool $claimsAreUserSupplied = false
	): void
	{
		$contextId = $contextData->getId();

		$settings = OpenIDPlugin::getOpenIDSettings($plugin, $contextId);

		// A managed field belongs to the provider. The notice the plugin shows
		// on the profile says so in as many words - "the data will be synced
		// whenever you log out and login again" - so provider claims must be
		// allowed to write it. Skipping it here left the field frozen at
		// whatever was first stored, with neither the user nor the provider
		// able to correct it. The claims that must not overwrite a managed
		// field are only the ones the Step 2 connect form collected from the
		// user, which arrive here in a UserClaims built from posted data.
		$protectedFields = $claimsAreUserSupplied ? ($settings['disableFields'] ?? []) : [];

		if (($settings['providerSync'] ?? false) && $claims !== null) {
			$sitePrimaryLocale = $contextData->getPrimaryLocale();

			if (!empty($claims->givenName) && ($protectedFields['givenName'] ?? null) != 1) {
				$user->setGivenName($claims->givenName, $sitePrimaryLocale);
			}

			if (!empty($claims->familyName) && ($protectedFields['familyName'] ?? null) != 1) {
				$user->setFamilyName($claims->familyName, $sitePrimaryLocale);
			}

			if (!empty($claims->email) && ($protectedFields['email'] ?? null) != 1 && Repo::user()->getByEmail($claims->email, true) === null) {
				$user->setEmail($claims->email);
			}
		}

		if ($selectedProvider === OpenIDPlugin::PROVIDER_ORCID && $claims && !empty($claims->id)) {
			self::prefillOrcid($user, $settings['provider'][$selectedProvider] ?? [], $claims->id);
		}

		$user->setData(OpenIDPlugin::USER_OPENID_LAST_PROVIDER_SETTING, $selectedProvider);

		if ($setProviderId && !empty($claims->id)) {
			$user->setData(OpenIDPlugin::getOpenIDUserSetting($selectedProvider), $claims->id);
			self::updateApiKey($plugin, $user, $settings);
		}

		Repo::user()->edit($user);
	}

	private static function notifyOrcidConflict(User $user, string $incomingUri): void
	{
		error_log(sprintf(
			'openid - user %d signed in with %s but keeps the verified %s',
			$user->getId(),
			$incomingUri,
			$user->getOrcid()
		));

		$notificationManager = new NotificationManager();
		$notificationManager->createTrivialNotification(
			$user->getId(),
			Notification::NOTIFICATION_TYPE_WARNING,
			['contents' => __('plugins.generic.openid.orcid.conflict', [
				'storedOrcid' => htmlspecialchars($user->getOrcid(), ENT_QUOTES, 'UTF-8'),
				'incomingOrcid' => htmlspecialchars($incomingUri, ENT_QUOTES, 'UTF-8'),
			])]
		);
	}

	/**
	 * Fill the ORCID ID after authentication.
	 */
	private static function prefillOrcid(User $user, array $providerSettings, string $orcidId): void
	{
		$incoming = self::generateOrcidUri($providerSettings, $orcidId);
		$stored = (string) $user->getOrcid();

		if ($stored === '') {
			$user->setOrcid($incoming);

			return;
		}

		if (self::bareOrcid($stored) !== self::bareOrcid($incoming) && $user->hasVerifiedOrcid()) {
			self::notifyOrcidConflict($user, $incoming);
		}
	}

	private static function generateOrcidUri(array $providerSettings, string $orcidId): string
	{
		if (preg_match('#^https?://#i', $orcidId)) {
			return $orcidId;
		}

		$issuer = rtrim((string) ($providerSettings['issuer'] ?? ''), '/');

		if ($issuer === '' && !empty($providerSettings['configUrl'])) {
			$parts = parse_url($providerSettings['configUrl']);

			if (!empty($parts['scheme']) && !empty($parts['host'])) {
				$issuer = $parts['scheme'] . '://' . $parts['host'];
			}
		}

		return $issuer === '' ? $orcidId : $issuer . '/' . $orcidId;
	}

	/**
	 * The ID without the environment prefix, so sandbox and production compare equal.
	 */
	private static function bareOrcid(string $value): string
	{
		return preg_match('#(\d{4}-\d{4}-\d{4}-\d{3}[\dX])#', $value, $matches) ? $matches[1] : $value;
	}

	/**
	 * Give the user a random API key, when the provider is configured to do so.
	 */
	private static function updateApiKey(OpenIDPlugin $plugin, User $user, array $settings)
	{
		if (!($settings['generateAPIKey'] ?? false)) {
			return;
		}

		if (!Config::getVar('security', 'api_key_secret')) {
			error_log($plugin->getName() . ' - api_key_secret not defined in configuration file');

			return;
		}

		if (!$user->getData('apiKey')) {
			$user->setData('apiKeyEnabled', true);
			$user->setData('apiKey', bin2hex(random_bytes(32)));
		}
	}

	/**
	 * Find the account a provider identity belongs to, disabled accounts included.
	 */
	private function getUserViaProviderId(string $idClaim, string $selectedProvider): ?User
	{
		foreach ([$idClaim, hash('sha256', $idClaim)] as $storedValue) {
			$userIds = Repo::user()->getCollector()
				->filterByStatus(Collector::STATUS_ALL)
				->filterBySettings([OpenIDPlugin::getOpenIDUserSetting($selectedProvider) => $storedValue])
				->getIds();

			if ($userIds->isNotEmpty()) {
				return Repo::user()->get($userIds->firstOrFail(), true);
			}
		}

		return null;
	}

	/**
	 * This function swaps the Auth code into a JWT that contains the user_details and a signature.
	 * An array with the access_token, id_token and/or refresh_token is returned on success, otherwise null.
	 * The OpenID implementation differs a bit between the providers. Some use an id_token, others a refresh token.
	 */
	private function getTokenViaAuthCode(array $providerSettings, string $authorizationCode, string $redirectUri, string $codeVerifier): ?array
	{
		$httpClient = Application::get()->getHttpClient();
		$params = [
			'code' => $authorizationCode,
			'grant_type' => 'authorization_code',
			'client_id' => $providerSettings['clientId'],
			'client_secret' => $providerSettings['clientSecret'],
			'redirect_uri' => $redirectUri,
			'code_verifier' => $codeVerifier,
		];

		try {
			$response = $httpClient->request(
				'POST',
				$providerSettings['tokenUrl'],
				[
					'headers' => ['Accept' => 'application/json'],
					'form_params' => $params,
				]
			);

			if ($response->getStatusCode() != 200) {
				error_log($this->plugin->getName() . ' - Guzzle Response != 200: ' . $response->getStatusCode());
				return null;
			}

			$result = $response->getBody()->getContents();
			$result = json_decode($result, true);

			if (isset($result['access_token'])) {
				// These are passed on to parameters typed string, so a provider that
				// sends one as an array - the multivalued-mapper mistake again, this
				// time on the token itself - would otherwise raise a TypeError, which
				// is an Error and not an Exception, and answer the user with HTTP 500.
				$single = function ($value) {
					if (is_array($value)) {
						$value = count($value) ? reset($value) : null;
					}

					return is_scalar($value) && !is_bool($value) ? (string) $value : null;
				};

				$accessToken = $single($result['access_token']);

				if ($accessToken === null || $accessToken === '') {
					error_log($this->plugin->getName() . ' - the token endpoint returned no usable access_token');

					return null;
				}

				return [
					'access_token' => $accessToken,
					OpenIDPlugin::ID_TOKEN_NAME => $single($result[OpenIDPlugin::ID_TOKEN_NAME] ?? null),
					'refresh_token' => $single($result['refresh_token'] ?? null),
				];
			}
		} catch (GuzzleException $e) {
			error_log($this->plugin->getName() . ' - Guzzle Exception thrown: ' . $e->getMessage());
		}

		return null;
	}

	/**
	 * Fetch the provider's signing keys from its JWKS endpoint.
	 *
	 * @return array<string, Key> Empty if it cannot be retrieved or parsed
	 */
	private function getSigningKeys(array $providerSettings): array
	{
		try {
			$response = Application::get()->getHttpClient()->request('GET', $providerSettings['certUrl'] ?? '');

			if ($response->getStatusCode() != 200) {
				error_log($this->plugin->getName() . ' - JWKS request returned ' . $response->getStatusCode());

				return [];
			}

			$jwks = json_decode($response->getBody()->getContents(), true);

			if (!is_array($jwks)) {
				// parseKeySet() takes a parameter typed array, so a gateway that
				// answers 200 with a bare JSON string reached it as a TypeError.
				error_log($this->plugin->getName() . ' - the JWKS endpoint did not return a JSON object');

				return [];
			}

			return JWK::parseKeySet($jwks, 'RS256');
		} catch (GuzzleException $e) {
			error_log($this->plugin->getName() . ' - JWKS request failed: ' . $e->getMessage());
		} catch (Exception $e) {
			error_log($this->plugin->getName() . ' - JWKS could not be parsed: ' . $e->getMessage());
		}

		return [];
	}

	/**
	 * Validate the id_token and return its claims.
	 *
	 * @param array<string, Key> $keys Indexed by kid
	 */
	private function getClaimsFromIdToken(string $idToken, array $keys, array $providerSettings, ?string $expectedNonce): ?UserClaims
	{
		try {
			$payload = (array) JWT::decode($idToken, $keys);
		} catch (Exception $e) {
			error_log($this->plugin->getName() . ' - id_token rejected: ' . $e->getMessage());

			return null;
		}

		$expectedIssuer = $providerSettings['issuer'] ?? null;

		// With no stored issuer there is nothing to compare the token against, so refuse
		// it instead of silently skipping the check.
		if (empty($expectedIssuer)) {
			error_log($this->plugin->getName() . ' - no issuer is stored for this provider; refusing the id_token');

			return null;
		}

		// Microsoft multi-tenant discovery returns the issuer with a {tenantid} placeholder
		if (str_contains($expectedIssuer, '{tenantid}')) {
			$expectedIssuer = str_replace('{tenantid}', (string) ($payload['tid'] ?? ''), $expectedIssuer);
		}

		if (($payload['iss'] ?? null) !== $expectedIssuer) {
			error_log($this->plugin->getName() . ' - id_token issuer mismatch');

			return null;
		}

		$clientId = $providerSettings['clientId'] ?? '';
		$audiences = (array) ($payload['aud'] ?? []);

		if (!in_array($clientId, $audiences, true)) {
			error_log($this->plugin->getName() . ' - id_token was not issued for this client');

			return null;
		}

		if (count($audiences) > 1 && ($payload['azp'] ?? null) !== $clientId) {
			error_log($this->plugin->getName() . ' - id_token azp mismatch');

			return null;
		}

		if ($expectedNonce !== null && !hash_equals($expectedNonce, (string) ($payload['nonce'] ?? ''))) {
			error_log($this->plugin->getName() . ' - id_token nonce mismatch');

			return null;
		}

		$claims = new UserClaims();
		$claims->setValues($payload);

		return $claims;
	}

	/**
	 * This function gets the user details from the UserInfo endpoint
	 */
	private function getClaimsFromUserInfo(array $providerSettings, array $token): ?UserClaims
	{
		$httpClient = Application::get()->getHttpClient();

		try {
			$response = $httpClient->request(
				'GET',
				$providerSettings['userInfoUrl'],
				[
					'headers' => [
						'Accept' => 'application/json',
						'Authorization' => 'Bearer ' . $token['access_token'],
					],
				]
			);

			if ($response->getStatusCode() != 200) {
				error_log($this->plugin->getName() . ' - Guzzle Response != 200: ' . $response->getStatusCode());
				return null;
			}

			$userInfo = json_decode($response->getBody()->getContents(), true);
			if($userInfo==null){
				try {
					$publicKey = $this->getOpenIDAuthenticationCert($providerSettings);
					$claims = $this->getClaimsFromJwt([$response->getBody()], $publicKey);

					return $claims;

				} catch (Exception $e) {
					error_log($e->getMessage());
				}
			} 

			if (!is_array($userInfo)) {
				// A proxy, captive portal or WAF in front of the endpoint can
				// answer 200 with an HTML body. Treating that as claims used to
				// reach the mapper as null and end the sign-in with HTTP 500.
				error_log($this->plugin->getName() . ' - the userinfo endpoint did not return a JSON object');

				return null;
			}

			$claims = new UserClaims();
			$claims->setValues($userInfo);

			return $claims;
		} catch (GuzzleException $e) {
			error_log($this->plugin->getName() . ' - Guzzle Exception thrown: ' . $e->getMessage());
			return null;
		}
	}

	private function getCompleteClaims(array $providerSettings, array $token, ?string $expectedNonce = null): ?UserClaims
	{
		$retUserClaims = new UserClaims();

		if (empty($token[OpenIDPlugin::ID_TOKEN_NAME])) {
			error_log($this->plugin->getName() . ' - provider returned no id_token');
			return null;
		}

		$keys = $this->getSigningKeys($providerSettings);
		if (empty($keys)) {
			return null;
		}

		$jwtClaims = $this->getClaimsFromIdToken(
			$token[OpenIDPlugin::ID_TOKEN_NAME],
			$keys,
			$providerSettings,
			$expectedNonce
		);

		if ($jwtClaims === null) {
			return null;
		}

		$retUserClaims->merge($jwtClaims);

		if (!$retUserClaims->isComplete()) {
			$userInfoClaims = $this->getClaimsFromUserInfo($providerSettings, $token);

			if ($userInfoClaims) {
				if ($userInfoClaims->id !== $jwtClaims->id) {
					error_log($this->plugin->getName() . ' - UserInfo describes a different subject than the id_token');

					return null;
				}

				$retUserClaims->merge($userInfoClaims); // Merge UserInfo claims into JWT claims
			}
		}

		return $retUserClaims;
	}

	/**
	 * Handle SSO errors
	 */
	private function handleSSOError(Request $request, ?string $contextPath, string $error, $errorMsg = null)
	{
		// Carried raw through the redirect; it is escaped where it is rendered.
		$ssoErrors = ['sso_error' => $error];

		if ($errorMsg) {
			$ssoErrors['sso_error_msg'] = $errorMsg;
		}

		return $request->redirect($contextPath, 'login', null, null, $ssoErrors);
	}
}
