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
use APP\plugins\generic\openid\classes\AuthPageHooksHelper;
use APP\plugins\generic\openid\classes\ContextData;
use APP\plugins\generic\openid\classes\UserSchemaHelper;
use APP\plugins\generic\openid\forms\OpenIDPluginSettingsForm;
use APP\plugins\generic\openid\handler\OpenIDHandler;
use APP\plugins\generic\openid\handler\OpenIDLoginHandler;
use Illuminate\Auth\Events\Login;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Event;
use PKP\core\PKPApplication;
use PKP\core\PKPRequest;
use PKP\form\FormBuilderVocabulary;
use PKP\linkAction\LinkAction;
use PKP\linkAction\request\AjaxModal;
use PKP\plugins\GenericPlugin;
use PKP\plugins\Hook;
use PKP\core\JSONMessage;
use PKP\user\form\ChangePasswordForm;
use PKP\user\form\ContactForm;
use PKP\user\form\IdentityForm;
use PKP\user\User;
use APP\template\TemplateManager;

class OpenIDPlugin extends GenericPlugin
{
	public const USER_OPENID_IDENTIFIER_SETTING_BASE = 'openid::';
	public const USER_OPENID_LAST_PROVIDER_SETTING = self::USER_OPENID_IDENTIFIER_SETTING_BASE . 'lastProvider';

	public const USER_OPENID_GENERATED_PASSWORD_SETTING = self::USER_OPENID_IDENTIFIER_SETTING_BASE . 'generatedPassword';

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

	private ?AuthPageHooksHelper $authPageHooks = null;

	public const SESSION_AUTH_REQUEST = 'openid::authRequest';

	public const SESSION_PENDING_LINK = 'openid::pendingLink';

	public function __construct() 
	{
		self::$publicOpenidProviders = collect([
			self::PROVIDER_ORCID => ["configUrl" => "https://orcid.org/.well-known/openid-configuration"],
			self::PROVIDER_GOOGLE => ["configUrl" => "https://accounts.google.com/.well-known/openid-configuration"],
			self::PROVIDER_MICROSOFT => ["configUrl" => "https://login.windows.net/{audience}/v2.0/.well-known/openid-configuration"],
			self::PROVIDER_APPLE => ["configUrl" => "https://appleid.apple.com/.well-known/openid-configuration"],
		]);
		$this->addToPublicOpenidProviders();
	}
	function addToPublicOpenidProviders(){
		$request = Application::get()->getRequest();
		$contextId = OpenIDPlugin::getContextData($request)->getId();
		$settingsTMP = OpenIDPlugin::getOpenIDSettings($this, $contextId);
		if(isset($settingsTMP['provider'])){
			foreach ($settingsTMP['provider'] as $key => $value) {
				if(str_contains($key, $this::PROVIDER_CUSTOM)){
					if (!self::$publicOpenidProviders->has($key)) {
						self::$publicOpenidProviders->put(
							$key , ["configUrl" => $value["configUrl"]]
						);
					}
				}
			}
		}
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
		// getEnabled() was called with no arguments
		if (func_num_args() === 0) {
			$contextId = $this->getCurrentContextId();
		}

		// getEnabled(PKPApplication::CONTEXT_SITE) was called
		if ($contextId === PKPApplication::CONTEXT_SITE) {
			$contextId = PKPApplication::CONTEXT_SITE;
		}

		// Regular behavior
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
			$userSchemaHelper = new UserSchemaHelper($this);
			$userSchemaHelper->register();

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

				if ($lastProvider) {
					TemplateManager::getManager($request)->addStyleSheet(
						'OpenIDPluginStyle',
						$request->getBaseUrl() . '/' . $this->getPluginPath() . '/css/style.css',
						['contexts' => ['frontend', 'backend']]
					);

					$this->lockPassword($request);
				}

				if ($lastProvider && isset($settings)
					&& ($settings['disableFields'] ?? false) && ($settings['providerSync'] ?? false)) {

					$this->protectManagedProfileFields($request, $settings);
				}

				Hook::add('LoadHandler', [$this, 'setPageHandler']);
				Event::listen(Login::class, [$this, 'clearProviderOnLocalLogin']);
				$this->authPageHooks()->register($request, $settings);
			}
		}

		return $success;
	}

	/**
	 * Forget the provider once the user signs in with a local password.
	 */
	public function clearProviderOnLocalLogin(Login $event): void
	{
		$user = $event->user;

		if (!$user instanceof User || !$user->getData(self::USER_OPENID_LAST_PROVIDER_SETTING)) {
			return;
		}

		$user->setData(self::USER_OPENID_LAST_PROVIDER_SETTING, null);
		Repo::user()->edit($user);
	}

	private function lockPassword(PKPRequest $request): void
	{
		$templateMgr = TemplateManager::getManager($request);
		$passwordFields = ['oldPassword', 'password', 'password2'];

		$templateMgr->setFieldsDisabled(ChangePasswordForm::class, ...$passwordFields);
		$templateMgr->hideFields(ChangePasswordForm::class, FormBuilderVocabulary::FIELD_FORM_BUTTONS);

		Hook::add('User::ChangePassword::BeforeFields', $this->noticeCallback('plugins.generic.openid.disables.fields.info.password'));
	}

	/** Whether the provider owns this profile field. */
	private function isFieldManaged(array $settings, string $field): bool
	{
		return ($settings['disableFields'][$field] ?? null) == 1;
	}

	private function protectManagedProfileFields(PKPRequest $request, array $settings): void
	{
		$templateMgr = TemplateManager::getManager($request);

		$identityFields = [];
		if ($this->isFieldManaged($settings, 'givenName')) {
			$identityFields[] = 'givenName';
		}

		if ($this->isFieldManaged($settings, 'familyName')) {
			$identityFields[] = 'familyName';
		}

		if (!empty($identityFields)) {
			$templateMgr->setFieldsReadonly(IdentityForm::class, ...$identityFields);
		}

		if ($this->isFieldManaged($settings, 'email')) {
			$templateMgr->setFieldsReadonly(ContactForm::class, 'email');
		}

		$apiKeyManaged = ($settings['generateAPIKey'] ?? null) == 1;
		if ($apiKeyManaged) {
			$this->authPageHooks()->inheritFormTemplate('apiprofileform', 'user/apiProfileForm.tpl', 'hideApiKeyActions');
		}

		if (!empty($identityFields)) {
			Hook::add('User::Identity::BeforeFields', $this->noticeCallback('plugins.generic.openid.disables.fields.info'));
		}

		if ($this->isFieldManaged($settings, 'email')) {
			Hook::add('User::Contact::BeforeFields', $this->noticeCallback('plugins.generic.openid.disables.fields.info'));
		}

		if ($apiKeyManaged) {
			Hook::add('User::APIProfile::BeforeFields', $this->noticeCallback('plugins.generic.openid.disables.fields.info.api'));
		}

		$this->refuseManagedFieldEdits($identityFields, $this->isFieldManaged($settings, 'email'));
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

	private function noticeCallback(string ...$localeKeys): callable
	{
		return function (string $hookName, array $args) use ($localeKeys): bool {
			$output = &$args[2];
			foreach ($localeKeys as $localeKey) {
				$output .= '<p class="cmp_notification">' . __($localeKey) . '</p>';
			}

			return false;
		};
	}

	private function authPageHooks(): AuthPageHooksHelper
	{
		return $this->authPageHooks ??= new AuthPageHooksHelper($this);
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
		}

		return false;
	}

	/**
	 * @copydoc Plugin::getActions($request, $actionArgs)
	 */
	public function getActions($request, $actionArgs)
	{
		$actions = parent::getActions($request, $actionArgs);

		$currentContextId = $this->getCurrentContextId();
		$siteWideEnabled = $this->getEnabled(PKPApplication::CONTEXT_SITE);

		if ($siteWideEnabled && $currentContextId != PKPApplication::CONTEXT_SITE) {
			return $actions;
		}

		if (!$siteWideEnabled && !$this->getEnabled($currentContextId)) {
			return $actions;
		}

		// if (($this->getEnabled(PKPApplication::CONTEXT_SITE) && $this->getCurrentContextId() != PKPApplication::CONTEXT_SITE) || (!$this->getEnabled($this->getCurrentContextId()))) {
		// 	return $actions;
		// }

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

	public const DEFAULT_CUSTOM_PROVIDER_SETTINGS = [
		'newProviderName' => '',
		'newProviderConfigUrl' => '',
		'newProviderBtnImg' => '',
		'newProviderBtnTxt' => '',
		'newProviderClientId' => '',
		'newProviderClientSecret' => ''
	];

	public static function getOpenIDSettings(OpenIDPlugin $plugin, ?int $contextId = null): array
	{
		$stored = json_decode((string) $plugin->getSetting($contextId, 'openIDSettings'), true);
		$settings = array_merge(self::DEFAULT_SETTINGS, is_array($stored) ? $stored : []);

		if (is_array($settings['provider'])) {
			foreach ($settings['provider'] as &$provider) {
				if (!empty($provider['clientSecret'])) {
					$provider['clientSecret'] = self::decryptSecret($provider['clientSecret']);
				}
			}

			unset($provider);
		}

		return $settings;
	}

	public static function encryptSecret(string $value): string
	{
		return Crypt::encryptString($value);
	}

	public static function decryptSecret(string $value): string
	{
		if (!self::looksEncrypted($value)) {
			return $value;
		}

		try {
			return Crypt::decryptString($value);
		} catch (DecryptException $e) {
			error_log('openidplugin - stored client secret could not be decrypted; app_key may have changed since it was saved. Re-enter the secret in the plugin settings.');

			return '';
		}
	}

	private static function looksEncrypted(string $value): bool
	{
		$decoded = base64_decode($value, true);
		if ($decoded === false) {
			return false;
		}

		$payload = json_decode($decoded, true);

		return is_array($payload) && isset($payload['iv'], $payload['value'], $payload['mac']);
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
	public static function encryptOrDecrypt(OpenIDPlugin $plugin, ?int $contextId, ?string $string, bool $encrypt = true): ?string
	{
		if (!isset($string)) {
			return null;
		}

		try {
			return $encrypt
				? Crypt::encryptString($string)
				: Crypt::decryptString($string);
		} catch (DecryptException $e) {
			error_log($plugin->getName() . ' - a stored value could not be decrypted; it may predate this encryption or the app_key may have changed.');

			return null;
		}
	}

	/**
	 * Returns whether the plugin is enabled sitewide
	 */
	function isEnabledSitewide()
	{
		return parent::getSetting(PKPApplication::CONTEXT_SITE, 'enabled');
	}
}

