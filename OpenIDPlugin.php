<?php

/**
 * @file OpenIDPlugin.php
 *
 * Copyright (c) 2020 Leibniz Institute for Psychology Information (https://leibniz-psychology.org/)
 * Copyright (c) 2024 Simon Fraser University
 * Copyright (c) 2024 John Willinsky
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class OpenIDPlugin
 *
 * @brief OpenIDPlugin class for plugin and handler registration
 */

namespace APP\plugins\generic\openid;

use APP\core\Application;
use APP\facades\Repo;
use PKP\config\Config;
use APP\plugins\generic\openid\classes\ContextData;
use APP\plugins\generic\openid\forms\OpenIDPluginSettingsForm;
use APP\plugins\generic\openid\handler\OpenIDHandler;
use APP\plugins\generic\openid\handler\OpenIDLoginHandler;
use Illuminate\Support\Collection;
use PKP\core\PKPApplication;
use PKP\core\PKPRequest;
use PKP\linkAction\LinkAction;
use PKP\linkAction\request\AjaxModal;
use PKP\plugins\GenericPlugin;
use PKP\plugins\Hook;
use PKP\core\JSONMessage;
use APP\template\TemplateManager;


class OpenIDPlugin extends GenericPlugin
{
	public const USER_OPENID_IDENTIFIER_SETTING_BASE = 'openid::';
	public const USER_OPENID_LAST_PROVIDER_SETTING = self::USER_OPENID_IDENTIFIER_SETTING_BASE . 'lastProvider';

	// OpenIDProviders
	public const PROVIDER_CUSTOM = 'custom';
	public const PROVIDER_ORCID = 'orcid';
	public const PROVIDER_GOOGLE = 'google';
	public const PROVIDER_MICROSOFT = 'microsoft';
	public const PROVIDER_APPLE = 'apple';

	// SSOErrors
	public const SSO_ERROR_CONNECT_DATA = 'connect_data';
	public const SSO_ERROR_CONNECT_KEY = 'connect_key';
	public const SSO_ERROR_CERTIFICATION = 'cert';
	public const SSO_ERROR_USER_DISABLED = 'disabled';
	public const SSO_ERROR_API_RETURNED = 'api_returned';

	// MicrosoftAudiences
	public const MICROSOFT_AUDIENCE_COMMON = 'common';
	public const MICROSOFT_AUDIENCE_CONSUMERS = 'consumers';
	public const MICROSOFT_AUDIENCE_ORGANIZATIONS = 'organizations';

	/**
	 * List of OpenID provider.
	 */
	public static Collection $publicOpenidProviders;

	public const ID_TOKEN_NAME = 'id_token';

	/** Per-provider state, nonce and PKCE verifier of an authorization request in flight */
	public const SESSION_AUTH_REQUEST = 'openid::authRequest';

	/** The provider identity that step 2 is about to bind, kept server side */
	public const SESSION_PENDING_LINK = 'openid::pendingLink';

	public function __construct() 
	{
		self::$publicOpenidProviders = collect([
			self::PROVIDER_CUSTOM => "",
			self::PROVIDER_ORCID => ["configUrl" => "https://orcid.org/.well-known/openid-configuration"],
			self::PROVIDER_GOOGLE => ["configUrl" => "https://accounts.google.com/.well-known/openid-configuration"],
			self::PROVIDER_MICROSOFT => ["configUrl" => "https://login.windows.net/{audience}/v2.0/.well-known/openid-configuration"],
			self::PROVIDER_APPLE => ["configUrl" => "https://appleid.apple.com/.well-known/openid-configuration"],
		]);
	}

	/**
	 * Replace the given provider's {$setting} placeholder in the configUrl with the provided value.
	 */
	public static function prepareMicrosoftConfigUrl(string $audience): string
	{
		return str_replace(
			'{audience}', 
			$audience, 
			self::$publicOpenidProviders->get(self::PROVIDER_MICROSOFT)['configUrl']
		);
	}

	function isSitePlugin()
	{
		return true;
	}
	/**
	 * Get the display name of this plugin
	 * @return string
	 */
	function getDisplayName()
	{
		return __('plugins.generic.openid.name');
	}

	/**
	 * Get the description of this plugin
	 * @return string
	 */
	function getDescription()
	{
		return __('plugins.generic.openid.description');
	}

	function getCanEnable()
	{
		// this plugin can't be enabled if it is already configured for the context == PKPApplication::CONTEXT_SITE
		if ($this->getCurrentContextId() != PKPApplication::CONTEXT_SITE && $this->getSetting(PKPApplication::CONTEXT_SITE, 'enabled')) {
			return false;
		}
		return true;
	}

	/**
	 * @copydoc LazyLoadPlugin::getCanDisable()
	 */
	function getCanDisable()
	{
		// this plugin can't be disabled if it is already configured for the context == PKPApplication::CONTEXT_SITE
		if ($this->getCurrentContextId() != PKPApplication::CONTEXT_SITE && $this->getSetting(PKPApplication::CONTEXT_SITE, 'enabled')) {
			return false;
		}

		return true;
	}

	/**
	 * @copydoc LazyLoadPlugin::setEnabled($enabled)
	 */
	function setEnabled($enabled)
	{
		$contextId = $this->getCurrentContextId();
		$this->updateSetting($contextId, 'enabled', $enabled, 'bool');
	}

	/**
	 * @copydoc LazyLoadPlugin::getEnabled()
	 */
	function getEnabled($contextId = null)
	{
		if ($contextId === null) {
			$contextId = $this->getCurrentContextId();
		}
		return $this->getSetting($contextId, 'enabled');
	}

	/**
	 * @copydoc Plugin::getSetting()
	 */
	function getSetting($contextId, $name)
	{
		if (parent::getSetting(PKPApplication::CONTEXT_SITE, 'enabled')) {
			return parent::getSetting(PKPApplication::CONTEXT_SITE, $name);
		} else {
			return parent::getSetting($contextId, $name);
		}
	}

	/**
	 * Register the plugin, if enabled
	 *
	 * @param $category
	 * @param $path
	 * @param $mainContextId
	 * @return true on success
	 */
	public function register($category, $path, $mainContextId = null)
	{
		$success = parent::register($category, $path, $mainContextId);
		$contextId = $this->getCurrentContextId();

		if ($success && $this->getEnabled($contextId)) {
			Hook::add('Schema::get::before::user', [$this, 'beforeGetSchema']);
			Hook::add('Schema::get::user', [$this, 'addToSchema']);
			Hook::add('User::edit', [$this, 'addIdpInfoToUser']);

			$settings = OpenIDPlugin::getOpenIDSettings($this, $contextId);
			if ($settings && isset($settings['provider']) && is_array($settings['provider']) && !empty($settings['provider'])) {
				$request = Application::get()->getRequest();

				$settings = OpenIDPlugin::getOpenIDSettings($this, $contextId);
				$requestUser = $request->getUser();

				$user = null;
				if ($requestUser) {
					$user = Repo::user()->get($request->getUser()->getId());
				}

				$lastProvider = null;
				if ($user) {
					$lastProvider = $user->getData(OpenIDPlugin::USER_OPENID_LAST_PROVIDER_SETTING);
				}

				if ($lastProvider && isset($settings)
					&& ($settings['disableFields'] ?? false) && ($settings['providerSync'] ?? false)) {
					
					$settings['disableFields']['lastProvider'] = $lastProvider;
					$settings['disableFields']['generateAPIKey'] = $settings['generateAPIKey'];

					$openIdGivenNameDisabledField = false;
					$openIdFamilyNameDisabledField = false;
					$openIdEmailDisabledField = false;

					$openIdDisableFields = $settings['disableFields'];

					if ($openIdDisableFields && (key_exists('givenName', $openIdDisableFields) && $openIdDisableFields['givenName'] == 1)) {
						$openIdGivenNameDisabledField = true;
					}

					if ($openIdDisableFields && (key_exists('familyName', $openIdDisableFields) && $openIdDisableFields['familyName'] == 1)) {
						$openIdFamilyNameDisabledField = true;
					}

					if ($openIdDisableFields && (key_exists('email', $openIdDisableFields) && $openIdDisableFields['email'] == 1)) {
						$openIdEmailDisabledField = true;
					}

					$templateMgr = TemplateManager::getManager($request);
					$templateMgr->assign([
						'openIdGivenNameDisabledField' => $openIdGivenNameDisabledField,
						'openIdFamilyNameDisabledField' => $openIdFamilyNameDisabledField,
						'openIdEmailDisabledField' => $openIdEmailDisabledField,
						'openIdDisableFields' => $openIdDisableFields,
					]);
					
					Hook::add('TemplateResource::getFilename', [$this, '_overridePluginTemplates']);

					$this->refuseManagedFieldEdits(
						array_merge(
							$openIdGivenNameDisabledField ? ['givenName'] : [],
							$openIdFamilyNameDisabledField ? ['familyName'] : []
						),
						$openIdEmailDisabledField
					);
				}

				Hook::add('LoadHandler', [$this, 'setPageHandler']);
			}
		}

		return $success;
	}

	/**
	 * Keep a managed field out of the profile form's input.
	 *
	 * Marking the field read-only only dresses the markup; a request posted
	 * straight to saveIdentity or saveContact still carries a value, and the
	 * form writes it.
	 *
	 * Dropping the name from the list the form reads is not enough on its own.
	 * The save path builds the form and calls readInputData() directly -
	 * initData() only runs afterwards, to re-render - so a dropped field holds
	 * no value at all. A required field then fails validation and the whole tab
	 * becomes unsavable, and an optional one passes validation and is written
	 * as null, deleting the stored value. So the stored value is seeded here,
	 * in the same callback, before the name is dropped: the form validates,
	 * execute() writes back what the provider last supplied, and the submitted
	 * value is ignored.
	 */
	private function refuseManagedFieldEdits(array $identityFields, bool $emailManaged): void
	{
		$drop = function (array $managed): callable {
			return function (string $hookName, array $args) use ($managed): bool {
				$form = $args[0];
				$vars = & $args[1];

				$user = method_exists($form, 'getUser') ? $form->getUser() : null;
				if (!$user) {
					$user = Application::get()->getRequest()->getUser();
				}

				// With no user there are no stored values to put back, and
				// dropping the names would erase the ones in the database.
				if (!$user) {
					return false;
				}

				foreach ($managed as $field) {
					$form->setData(
						$field,
						$field === 'email' ? $user->getEmail() : $user->getData($field)
					);
				}

				$vars = array_values(array_diff($vars, $managed));

				return false;
			};
		};

		if (!empty($identityFields)) {
			Hook::add('identityform::readuservars', $drop($identityFields));
		}

		if ($emailManaged) {
			Hook::add('contactform::readuservars', $drop(['email']));
		}
	}

	/**
	 * Add properties for OpenId to the User entity for storage in the database.
	 *
	 * @param string $hookName `Schema::get::user`
	 * @param array $args [
	 *
	 *      @option stdClass $schema
	 * ]
	 *
	 */
	public function addToSchema(string $hookName, array $args): bool
	{
		$schema = &$args[0];

		$pluginSpecificFields = $this->getPluginSpecificFields();

		foreach ($pluginSpecificFields as $pluginSpecificField) {
			$schema->properties->{$pluginSpecificField} = (object) [
				'type' => 'string',
				'apiSummary' => true,
				'validation' => ['nullable'],
			];
		}

		return false;
	}

	public function getPluginSpecificFields(): array
	{
		$pluginSpecificFields = [
			OpenIDPlugin::USER_OPENID_LAST_PROVIDER_SETTING,
		];

		$providers = OpenIDPlugin::$publicOpenidProviders;
		foreach ($providers as $key => $value) {
			$pluginSpecificFields[] = OpenIDPlugin::getOpenIDUserSetting($key);
		}

		return $pluginSpecificFields;
	}

	/**
	 * Manage force reload of this schema.
	 *
	 * @param string $hookName `Schema::get::before::user`
	 * @param array $args [
	 *
	 *      @option bool $forceReload
	 * ]
	 *
	 */
	public function beforeGetSchema(string $hookName, bool &$forceReload): bool
	{
		$forceReload = true;

		return false;
	}

	/**
	 * Manage force reload of this schema.
	 *
	 * @param string $hookName `Schema::get::before::user`
	 * @param array $args [
	 *
	 *      @option User $newUser
	 *      @option User $user
	 *      @option array $params
	 * ]
	 *
	 */
	public function addIdpInfoToUser(string $hookName, array $args): bool
	{
		$newUser = $args[0];

		// A disabled account still has to keep its settings through an edit, and
		// get() hides disabled users unless asked for them.
		$dbUser = Repo::user()->get($newUser->getId(), true);

		if (!$dbUser) {
			return false;
		}

		$pluginSpecificFields = $this->getPluginSpecificFields();

		foreach ($pluginSpecificFields as $pluginSpecificField) {
			$dbUserFieldValue = $dbUser->getData($pluginSpecificField);

			// hasData(), not isset(): a field the user deliberately cleared was still sent,
			// and must not be refilled from the database
			if (isset($dbUserFieldValue) && !$newUser->hasData($pluginSpecificField)) {
				$newUser->setData($pluginSpecificField, $dbUserFieldValue);
			}
		}

		return false;
	}

	/**
	 * Loads Handler for login, registration, sign-out and the plugin specific urls.
	 * Adds JavaScript and Style files to the template.
	 */
	public function setPageHandler(string $hookName, array $params): bool
	{
		$page = $params[0];
		$op = $params[1];
		$request = Application::get()->getRequest();
		$templateMgr = TemplateManager::getManager($request);

		$handler = & $params[3];

		$templateMgr->addStyleSheet('OpenIDPluginStyle', $request->getBaseUrl().'/'.$this->getPluginPath().'/css/style.css');
		$templateMgr->addJavaScript('OpenIDPluginScript', $request->getBaseUrl().'/'.$this->getPluginPath().'/js/scripts.js');
		$templateMgr->assign('openIDImageURL', $request->getBaseUrl().'/'.$this->getPluginPath().'/images/');

		switch ("$page/$op") {
			case 'openid/doAuthentication':
			case 'openid/registerOrConnect':
				$handler = new OpenIDHandler($this);
				return true;
			case 'login/index':
			case 'login/legacyLogin':
			case 'login/signOut':
				$handler = new OpenIDLoginHandler($this);
				return true;
			case 'user/register':
				if (!$request->isPost()) {
					$handler = new OpenIDLoginHandler($this);
					return true;
				}
				break;
		}

		return false;
	}

	/**
	 * @copydoc Plugin::getActions($request, $actionArgs)
	 */
	public function getActions($request, $actionArgs)
	{
		$actions = parent::getActions($request, $actionArgs);

		if (($this->getEnabled(PKPApplication::CONTEXT_SITE) && $this->getCurrentContextId() != PKPApplication::CONTEXT_SITE) || (!$this->getEnabled())) {
			return $actions;
		}

		$router = $request->getRouter();
		$linkAction = new LinkAction(
			'settings',
			new AjaxModal(
				$router->url(
					$request,
					null,
					null,
					'manage',
					null,
					[
						'verb' => 'settings',
						'plugin' => $this->getName(),
						'category' => 'generic',
					]
				),
				$this->getDisplayName()
			),
			__('manager.plugins.settings'),
			null
		);
		array_unshift($actions, $linkAction);

		return $actions;
	}

	/**
	 * @copydoc Plugin::manage($args, $request)
	 */
	public function manage($args, $request)
	{
		switch ($request->getUserVar('verb')) {
			case 'settings':
				$form = new OpenIDPluginSettingsForm($this);

				if (!$request->getUserVar('save')) {
					$form->initData();

					return new JSONMessage(true, $form->fetch($request));
				}

				$form->readInputData();
				if ($form->validate()) {
					$form->execute();

					return new JSONMessage(true);
				}
		}

		return parent::manage($args, $request);
	}

	/**
	 * Fetch a provider's .well-known/openid-configuration document.
	 *
	 * @return array|null The decoded document, or null when it cannot be read.
	 */
	public static function loadOpenIdConfig(string $configUrl): ?array
	{
		if (empty($configUrl)) {
			return null;
		}

		try {
			$response = Application::get()->getHttpClient()->request('GET', $configUrl, [
				'headers' => ['Accept' => 'application/json'],
				'allow_redirects' => ['strict' => true],
			]);
		} catch (\Throwable $e) {
			// Also reached from the login path, so a provider that cannot be
			// contacted must not become a fatal error.
			return null;
		}

		$config = json_decode($response->getBody()->getContents(), true);

		return is_array($config) ? $config : null;
	}

	/**
	 * Make sure the provider has a recorded issuer, fetching it once if it has none.
	 *
	 * Installations configured before the issuer was recorded have no stored value,
	 * and the id_token issuer check would refuse every sign-in - including users
	 * already linked to the provider. Take it from the discovery document and keep
	 * it, so those users keep working without the administrator re-saving settings.
	 */
	public static function ensureIssuer(OpenIDPlugin $plugin, ?int $contextId, string $providerName, array $providerSettings): array
	{
		if (!empty($providerSettings['issuer'])) {
			return $providerSettings;
		}

		$config = self::loadOpenIdConfig($providerSettings['configUrl'] ?? '');
		$issuer = $config['issuer'] ?? null;

		if (empty($issuer)) {
			return $providerSettings;
		}

		$providerSettings['issuer'] = $issuer;

		// Persist through the stored value, never the array above: that one comes
		// back from getOpenIDSettings() with the client secret decrypted, and
		// saving it would write the secret out in the clear.
		$stored = json_decode((string) $plugin->getSetting($contextId, 'openIDSettings'), true);

		if (is_array($stored['provider'][$providerName] ?? null)) {
			$stored['provider'][$providerName]['issuer'] = $issuer;
			$plugin->updateSetting($contextId, 'openIDSettings', json_encode($stored), 'string');
		}

		return $providerSettings;
	}

	/**
	 * Every setting this plugin understands, and the value to answer with when the
	 * stored configuration does not carry it.
	 *
	 */
	public const DEFAULT_SETTINGS = [
		'provider' => [],
		'legacyLogin' => true,
		'legacyRegister' => false,
		'disableConnect' => false,
		'hashSecret' => '',
		'generateAPIKey' => false,
		'providerSync' => false,
		'disableFields' => [],
	];

	public static function getOpenIDSettings(OpenIDPlugin $plugin, int $contextId): array
	{
		$stored = json_decode((string) $plugin->getSetting($contextId, 'openIDSettings'), true);
		return array_merge(self::DEFAULT_SETTINGS, is_array($stored) ? $stored : []);
	}

	public static function getContextData(PKPRequest $request): ContextData
	{
		$context = $request->getContext();
		$site = $request->getSite();

		return new ContextData($site, $context);
	}

	public static function getOpenIDUserSetting(string $provider): string
	{
		return OpenIDPlugin::USER_OPENID_IDENTIFIER_SETTING_BASE . $provider;
	}

	/**
	 * De-/Encrypt function to hide some important things.
	 */
	public static function encryptOrDecrypt(OpenIDPlugin $plugin, int $contextId, ?string $string, bool $encrypt = true): ?string
	{
		if (!isset($string)) {
			return null;
		}

		$key = self::getEncryptionKey($plugin, $contextId);

		if ($key === null) {
			error_log($plugin->getName() . ' - no hash secret and no security salt, so the value cannot be protected.');

			return null;
		}

		return $encrypt ? self::encryptValue($string, $key) : self::decryptValue($plugin, $string, $key);
	}

	/**
	 * Derive a fixed-length key from the configured secret, or the security salt.
	 */
	private static function getEncryptionKey(OpenIDPlugin $plugin, int $contextId): ?string
	{
		$settings = OpenIDPlugin::getOpenIDSettings($plugin, $contextId);
		$secret = (string) ($settings['hashSecret'] ?? '');

		if ($secret === '') {
			$secret = (string) Config::getVar('security', 'salt');
		}

		return $secret === '' ? null : hash('sha256', $secret, true);
	}

	/**
	 * Encrypt with a fresh IV each time and authenticate the result.
	 */
	private static function encryptValue(string $string, string $key): ?string
	{
		$iv = random_bytes(16);
		$cipherText = openssl_encrypt($string, 'AES-256-CBC', $key, OPENSSL_RAW_DATA, $iv);

		if ($cipherText === false) {
			return null;
		}

		$mac = hash_hmac('sha256', $iv . $cipherText, $key, true);

		return base64_encode($iv . $mac . $cipherText);
	}

	private static function decryptValue(OpenIDPlugin $plugin, string $string, string $key): ?string
	{
		$raw = base64_decode($string, true);

		if ($raw === false || strlen($raw) <= 48) {
			error_log($plugin->getName() . ' - a stored value could not be decrypted; it may predate this encryption or the secret may have changed.');

			return null;
		}

		$iv = substr($raw, 0, 16);
		$mac = substr($raw, 16, 32);
		$cipherText = substr($raw, 48);

		if (!hash_equals(hash_hmac('sha256', $iv . $cipherText, $key, true), $mac)) {
			error_log($plugin->getName() . ' - a stored value failed its integrity check.');

			return null;
		}

		$plain = openssl_decrypt($cipherText, 'AES-256-CBC', $key, OPENSSL_RAW_DATA, $iv);

		return $plain === false ? null : $plain;
	}

	/**
	 * Returns whether the plugin is enabled sitewide
	 */
	function isEnabledSitewide()
	{
		return parent::getSetting(PKPApplication::CONTEXT_SITE, 'enabled');
	}
}

