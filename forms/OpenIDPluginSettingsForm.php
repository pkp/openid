<?php

/**
 * @file forms/OpenIDPluginSettingsForm.php
 *
 * Copyright (c) 2020 Leibniz Institute for Psychology Information (https://leibniz-psychology.org/)
 * Copyright (c) 2024 Simon Fraser University
 * Copyright (c) 2024 John Willinsky
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class OpenIDPluginSettingsForm
 *
 * @brief Form class for OpenID Authentication Plugin settings
 */

namespace APP\plugins\generic\openid\forms;

use APP\core\Application;
use APP\notification\NotificationManager;
use APP\plugins\generic\openid\handler\OpenIDHandler;
use APP\plugins\generic\openid\OpenIDPlugin;
use APP\template\TemplateManager;
use GuzzleHttp\Exception\ClientException;
use PKP\core\PKPApplication;
use PKP\form\Form;
use PKP\form\validation\FormValidatorPost;
use PKP\form\validation\FormValidatorCSRF;
use PKP\notification\Notification as PKPNotification;
use Throwable;

class OpenIDPluginSettingsForm extends Form
{
	private const HIDDEN_CHARS = '******';

	/**
	 * OpenIDPluginSettingsForm constructor.
	 */
	public function __construct(private OpenIDPlugin $plugin)
	{
		parent::__construct($plugin->getTemplateResource('settings.tpl'));

		$this->addCheck(new FormValidatorPost($this));
		$this->addCheck(new FormValidatorCSRF($this));
	}

	/**
	 * @copydoc Form::initData()
	 */
	function initData()
	{
		$request = Application::get()->getRequest();
		$settings = OpenIDPlugin::getOpenIDSettings($this->plugin, OpenIDPlugin::getContextData($request)->getId());
		$provider = $settings['provider'];

		if ($provider && is_array($provider)) {
			foreach ($provider as &$prov) {
				if (!empty($prov['clientId'])) {
					$prov['clientId'] = self::HIDDEN_CHARS;
				}
				if (!empty($prov['clientSecret'])) {
					$prov['clientSecret'] = self::HIDDEN_CHARS;
				}
			}
		}

		$microsoftAudienceArray = [
			OpenIDPlugin::MICROSOFT_AUDIENCE_COMMON => OpenIDPlugin::MICROSOFT_AUDIENCE_COMMON,
			OpenIDPlugin::MICROSOFT_AUDIENCE_CONSUMERS => OpenIDPlugin::MICROSOFT_AUDIENCE_CONSUMERS,
			OpenIDPlugin::MICROSOFT_AUDIENCE_ORGANIZATIONS => OpenIDPlugin::MICROSOFT_AUDIENCE_ORGANIZATIONS,
		];

		// Every stored key is answered for by OpenIDPlugin::DEFAULT_SETTINGS
		$this->_data = $settings + [
			'initProvider' => OpenIDPlugin::$publicOpenidProviders,
			'microsoftAudiences' => $microsoftAudienceArray,
			'microsoftAudienceDefault' => OpenIDPlugin::MICROSOFT_AUDIENCE_CONSUMERS,
		];
		$this->_data['provider'] = $provider;

		parent::initData();
	}

	/**
	 * @copydoc Form::readInputData()
	 */
	function readInputData()
	{
		$this->readUserVars(array_keys(OpenIDPlugin::DEFAULT_SETTINGS) + array_keys(OpenIDPlugin::DEFAULT_CUSTOM_PROVIDER_SETTINGS));
		parent::readInputData();
	}

	/**
	 * @copydoc Form::fetch()
	 */
	public function fetch($request, $template = null, $display = false)
	{
		$redirectURL = $request->getDispatcher()
			->url($request, PKPApplication::ROUTE_PAGE, OpenIDPlugin::getContextData($request)->getPath(), 'openid', 'doAuthentication');
		
		$templateMgr = TemplateManager::getManager($request);
		$templateMgr->assign([
			'pluginName' => $this->plugin->getName(),
			'redirectUrl' => $redirectURL,
		]);

		return parent::fetch($request, $template, $display);
	}

	/**
	 * @copydoc Form::execute()
	 */
	function execute(...$functionArgs)
	{
		$request = Application::get()->getRequest();
		$userId = $request->getUser()?->getId();
		$notificationMgr = new NotificationManager();

		try {
			$contextId = OpenIDPlugin::getContextData($request)->getId();
			$settingsTMP = OpenIDPlugin::getOpenIDSettings($this->plugin, $contextId);

			$providerList = $this->getData('provider');
			if ($this->getData('newProviderName')) {
				if ($this->getData('newProviderName') == "" || $this->getData('newProviderConfigUrl') == "") {
					return;
				}

				$newProviderName = OpenIDPlugin::PROVIDER_CUSTOM . $this->getData('newProviderName');
	
				$newProvider = [];
				$newProvider["active"] = "1";
				$newProvider["configUrl"] = $this->getData('newProviderConfigUrl');
				$newProvider["btnImg"] = $this->getData('newProviderBtnImg');
				$newProvider["btnTxt"] = $this->getData('newProviderBtnTxt');
				$newProvider["clientId"] = $this->getData('newProviderClientId');
				$newProvider["clientSecret"] = $this->getData('newProviderClientSecret');

				if (!isset($providerList[$newProviderName])) {
					$providerList[$newProviderName] = $newProvider;
				}
			}
			$providerListResult = $this->_createProviderList($providerList, $settingsTMP['provider'] ?? null);

			foreach ($providerListResult as &$provider) {
				if (!empty($provider['clientSecret'])) {
					$provider['clientSecret'] = OpenIDPlugin::encryptSecret($provider['clientSecret']);
				}
			}

			unset($provider);

			$settings = [];
			foreach (array_keys(OpenIDPlugin::DEFAULT_SETTINGS) as $key) {
				$settings[$key] = $this->getData($key);
			}
			$settings['provider'] = $providerListResult;
			$this->plugin->updateSetting($contextId, 'openIDSettings', json_encode($settings), 'string');

			if ($userId) {
				$notificationMgr->createTrivialNotification(
					$userId,
					PKPNotification::NOTIFICATION_TYPE_SUCCESS,
					['contents' => __('common.changesSaved')]
				);
			}
		} catch (Throwable $e) {
			error_log('OpenID plugin settings save failed: ' . $e->getMessage());
			if ($userId) {
				$notificationMgr->createTrivialNotification(
					$userId,
					PKPNotification::NOTIFICATION_TYPE_ERROR,
					['contents' => __('plugins.generic.openid.settings.changesFailed')]
				);
			}
		}

		return parent::execute();
	}

	/**
	 * Creates a complete list of the provider with all necessary endpoint URL's.
	 * Therefore this->_loadOpenIdConfig is called, to get the URL's via openid-configuration endpoint.
	 * This function is called when the settings are executed to refresh the auth, token, cert and logout/revoke URL's.
	 *
	 * @return array complete list of enabled provider including all necessary endpoint URL's
	 */
	private function _createProviderList(?array $providerList, ?array $providerListDB): array
	{
		$providerListResult = [];

		if (isset($providerList) && is_array($providerList)) {
			foreach ($providerList as $name => &$provider) { // Note: Use reference to modify $provider directly
				if (!($provider['active'] ?? false)) {
					continue;
				}

				$providerDB = $providerListDB[$name] ?? null;
				if (is_array($providerListDB) && $providerDB) {
					// Simplified checks and assignments for clientId and clientSecret
					$provider['clientId'] = $provider['clientId'] ?? '';
					if (empty($provider['clientId']) || $provider['clientId'] == self::HIDDEN_CHARS) {
						$provider['clientId'] = !empty($providerDB['clientId']) ? $providerDB['clientId'] : '';
					}

					$provider['clientSecret'] = $provider['clientSecret'] ?? '';
					if (empty($provider['clientSecret']) || $provider['clientSecret'] == self::HIDDEN_CHARS) {
						$provider['clientSecret'] = !empty($providerDB['clientSecret']) ? $providerDB['clientSecret'] : '';
					}
				}

				if ($name == OpenIDPlugin::PROVIDER_MICROSOFT) {
					$provider['configUrl'] = OpenIDPlugin::prepareMicrosoftConfigUrl($provider['audience']);
				}

				$openIdConfig = $this->_loadOpenIdConfig($provider['configUrl'] ?? '');
				if (is_array($openIdConfig)) {
					$provider['issuer'] = $openIdConfig['issuer'] ?? null;
					$provider['authUrl'] = $openIdConfig['authorization_endpoint'] ?? null;
					$provider['tokenUrl'] = $openIdConfig['token_endpoint'] ?? null;
					$provider['userInfoUrl'] = $openIdConfig['userinfo_endpoint'] ?? null;
					$provider['certUrl'] = $openIdConfig['jwks_uri'] ?? null;
					$provider['logoutUrl'] = $openIdConfig['end_session_endpoint'] ?? null;
					$provider['revokeUrl'] = $openIdConfig['revocation_endpoint'] ?? null;
					$provider['introspectionUrl'] = $openIdConfig['introspection_endpoint'] ?? null;
					$providerListResult[$name] = $provider;
				} elseif (is_array($providerDB)) {
					// Discovery failed: keep the stored endpoints instead of losing the provider.
					foreach (['issuer', 'authUrl', 'tokenUrl', 'userInfoUrl', 'certUrl', 'logoutUrl', 'revokeUrl', 'introspectionUrl'] as $endpoint) {
						$provider[$endpoint] = $providerDB[$endpoint] ?? null;
					}

					error_log($this->plugin->getName() . ' - could not read the OpenID configuration of provider "' . $name . '"; kept the endpoints already stored');
					$providerListResult[$name] = $provider;
				}
			}
			unset($provider); // Unset reference to avoid potential issues later
		}

		return $providerListResult;
	}

	/**
	 * Calls the .well-known/openid-configuration which is provided in the $configURL and returns the result on success
	 *
	 * @return mixed|null
	 */
	private function _loadOpenIdConfig(string $configUrl): ?array
	{
		return OpenIDPlugin::loadOpenIdConfig($configUrl);
	}
}
