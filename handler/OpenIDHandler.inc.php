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

use Firebase\JWT\JWT;
use GuzzleHttp\Exception\GuzzleException;
use phpseclib\Crypt\RSA;
use phpseclib\Math\BigInteger;

import('classes.handler.Handler');
import('plugins.generic.openid.classes.UserClaims');
import('plugins.generic.openid.forms.OpenIDStep2Form');

class OpenIDHandler extends Handler
{
	/** @var OpenIDPlugin */
	protected $plugin;

	public function __construct()
	{
		$this->plugin =  PluginRegistry::getPlugin('generic', KEYCLOAK_PLUGIN_NAME);
	}

	public function authorize($request, &$args, $roleAssignments)
	{
		$this->setEnforceRestrictedSite(false);
		return parent::authorize($request, $args, $roleAssignments);
	}

	/**
	 * This function is called via OpenID provider redirect URL.
	 * It receives the authentication code via the get parameter and uses $this->_getTokenViaAuthCode to exchange the code into a JWT
	 * The id_token is validated against the provider's JWKS fetched by $this->getSigningKeys.
	 * If the JWT and the key are successfully retrieved, the JWT is validated and extracted using $this->_validateAndExtractToken.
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

		$sessionManager = SessionManager::getManager();
		$session = $sessionManager->getUserSession();

		$pending = $session->getSessionVar(OpenIDPlugin::SESSION_AUTH_REQUEST);
		$pending = is_array($pending) ? $pending : [];
		$authRequest = $pending[$selectedProvider] ?? null;

		// Consume the slot before validating, so a replay cannot reuse it
		unset($pending[$selectedProvider]);
		$session->setSessionVar(OpenIDPlugin::SESSION_AUTH_REQUEST, $pending);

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

		$user = $this->getUserViaProviderId($userClaims->id, $selectedProvider);
		if (!$user) {
			$session->setSessionVar(OpenIDPlugin::ID_TOKEN_NAME, OpenIDPlugin::encryptOrDecrypt($this->plugin, $contextId, $token[OpenIDPlugin::ID_TOKEN_NAME]));

			// The identity stays on the server, the form only collects the account details
			$session->setSessionVar(OpenIDPlugin::SESSION_PENDING_LINK, [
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

		$session->setSessionVar(OpenIDPlugin::ID_TOKEN_NAME, OpenIDPlugin::encryptOrDecrypt($this->plugin, $contextId, $token[OpenIDPlugin::ID_TOKEN_NAME]));

		if ($user->hasRole(
			[
				ROLE_ID_SITE_ADMIN, 
				ROLE_ID_MANAGER, 
				ROLE_ID_SUB_EDITOR, 
				ROLE_ID_AUTHOR, 
				ROLE_ID_REVIEWER, 
				ROLE_ID_ASSISTANT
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

		$session = SessionManager::getManager()->getUserSession();

		if (!is_array($session->getSessionVar(OpenIDPlugin::SESSION_PENDING_LINK))) {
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
		$userDao = DAORegistry::getDAO('UserDAO');
		$userSettingsDao = DAORegistry::getDAO('UserSettingsDAO');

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

			if (!empty($claims->email) && ($protectedFields['email'] ?? null) != 1 && $userDao->getUserByEmail($claims->email, true) === null) {
				$user->setEmail($claims->email);
			}

			if (!empty($claims->id) && $selectedProvider === OpenIDPlugin::PROVIDER_ORCID) {
				$user->setOrcid($claims->id);
			}
		}

		$user->setData(OpenIDPlugin::USER_OPENID_LAST_PROVIDER_SETTING, $selectedProvider);
		$userSettingsDao->updateSetting($user->getId(), OpenIDPlugin::USER_OPENID_LAST_PROVIDER_SETTING, $selectedProvider, 'string');

		if ($setProviderId && !empty($claims->id)) {
			$userSettingsDao->updateSetting($user->getId(), OpenIDPlugin::getOpenIDUserSetting($selectedProvider), $claims->id, 'string');

			self::updateApiKey($plugin, $user, $settings);
		}

		$userDao->updateObject($user);
	}

	/**
	 * Give the user an API key, when the provider is configured to do so.
	 *
	 * The key is random, as core's own APIProfileForm makes it. Deriving it from the
	 * provider identifier would make it guessable from public information: an ORCID iD,
	 * for one, is published by design. It is also only issued once, instead of being
	 * replaced on every sign-in.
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
	 * Find the account a provider identity belongs to.
	 *
	 * Disabled accounts are included, so that the caller reports the account as disabled
	 * instead of offering to register or connect a second one. The settings filter takes
	 * a name => value map; the hashed lookup used to pass a list, so it never matched.
	 */
	private function getUserViaProviderId(string $idClaim, string $selectedProvider): ?User
	{
		/** @var UserDAO $userDao */
		$userDao = DAORegistry::getDAO('UserDAO');

		$userWithSameIdClaim = $userDao->getBySetting(OpenIDPlugin::getOpenIDUserSetting($selectedProvider), $idClaim);
		
		if (isset($userWithSameIdClaim)) {
			return $userWithSameIdClaim;
		}

		$userWithSameIdClaim = $userDao->getBySetting(OpenIDPlugin::getOpenIDUserSetting($selectedProvider), hash('sha256', $idClaim));

		if (isset($userWithSameIdClaim)) {
			return $userWithSameIdClaim;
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
	 * Fetch the provider's RS256 signing keys from its JWKS endpoint, as PEM.
	 *
	 * Uses the core's phpseclib, so the plugin needs no dependency of its own.
	 *
	 * @return string[] Empty if it cannot be retrieved or parsed
	 */
	private function getSigningKeys(array $providerSettings): array
	{
		$publicKeys = [];

		try {
			$response = Application::get()->getHttpClient()->request('GET', $providerSettings['certUrl'] ?? '');

			if ($response->getStatusCode() != 200) {
				error_log($this->plugin->getName() . ' - JWKS request returned ' . $response->getStatusCode());

				return [];
			}

			$jwks = json_decode($response->getBody()->getContents(), true);

			if (!is_array($jwks)) {
				error_log($this->plugin->getName() . ' - the JWKS endpoint did not return a JSON object');

				return [];
			}

			foreach ($jwks['keys'] ?? [] as $key) {
				// Compare, do not assign: only RSA keys can carry an RS256 signature
				if (($key['kty'] ?? null) !== 'RSA' || (isset($key['alg']) && $key['alg'] !== 'RS256')) {
					continue;
				}

				if (is_array($key['x5c'] ?? null)) {
					foreach ($key['x5c'] as $cert) {
						if (!empty($cert)) {
							$publicKeys[] = '-----BEGIN CERTIFICATE-----' . PHP_EOL
								. chunk_split($cert, 64, PHP_EOL)
								. '-----END CERTIFICATE-----' . PHP_EOL;
						}
					}
				} elseif (isset($key['n'], $key['e'])) {
					// OJS 3.3 ships phpseclib 2, which has no PublicKeyLoader.
					$rsa = new RSA();
					$rsa->loadKey([
						'n' => new BigInteger(JWT::urlsafeB64Decode($key['n']), 256),
						'e' => new BigInteger(JWT::urlsafeB64Decode($key['e']), 256),
					]);
					$publicKeys[] = $rsa->getPublicKey();
				}
			}
		} catch (GuzzleException $e) {
			error_log($this->plugin->getName() . ' - JWKS request failed: ' . $e->getMessage());
		} catch (Exception $e) {
			error_log($this->plugin->getName() . ' - JWKS could not be parsed: ' . $e->getMessage());
		}

		return $publicKeys;
	}

	/**
	 * Validate the id_token and return its claims.
	 *
	 * @param string[] $keys The provider's signing keys, as PEM
	 */
	private function getClaimsFromIdToken(string $idToken, array $keys, array $providerSettings, ?string $expectedNonce): ?UserClaims
	{
		$payload = null;
		$lastError = 'no signing key matched';

		foreach ($keys as $publicKey) {
			try {
				$payload = (array) JWT::decode($idToken, $publicKey, ['RS256']);
				break;
			} catch (Exception $e) {
				$lastError = $e->getMessage();
			}
		}

		if ($payload === null) {
			error_log($this->plugin->getName() . ' - id_token rejected: ' . $lastError);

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
		if (strpos($expectedIssuer, '{tenantid}') !== false) {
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
