<?php

/**
 * @file forms/OpenIDStep2Form.php
 *
 * Copyright (c) 2020 Leibniz Institute for Psychology Information (https://leibniz-psychology.org/)
 * Copyright (c) 2024 Simon Fraser University
 * Copyright (c) 2024 John Willinsky
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @class OpenIDStep2Form
 *
 * @brief Form class for the second step which is needed if no local user was found with the OpenID identifier
 */

namespace APP\plugins\generic\openid\forms;

use APP\core\Application;
use APP\plugins\generic\openid\classes\UserClaims;
use APP\plugins\generic\openid\handler\OpenIDHandler;
use APP\plugins\generic\openid\OpenIDPlugin;
use APP\template\TemplateManager;
use PKP\core\Core;
use PKP\security\Role;
use PKP\security\Validation;
use PKP\user\form\UserFormHelper;
use PKP\user\User;
use PKP\userGroup\UserGroup;
use Sokil\IsoCodes\IsoCodesFactory;
use PKP\form\Form;
use PKP\form\validation\FormValidatorPost;
use PKP\form\validation\FormValidatorCSRF;
use PKP\form\validation\FormValidator;
use PKP\config\Config;
use PKP\form\validation\FormValidatorEmail;
use PKP\form\validation\FormValidatorAltcha;
use PKP\form\validation\FormValidatorReCaptcha;
use PKP\form\validation\FormValidatorUsername;
use PKP\form\validation\FormValidatorCustom;
use APP\facades\Repo;
use PKP\facades\Locale;

class OpenIDStep2Form extends Form
{
	private $contextId;

	/**
	 * OpenIDStep2Form constructor.
	 */
	function __construct(private OpenIDPlugin $plugin, private ?string $selectedProvider = null, private ?UserClaims $claims = null)
	{
		$this->contextId = OpenIDPlugin::getContextData(Application::get()->getRequest())->getId();

		$this->addCheck(new FormValidatorPost($this));
		$this->addCheck(new FormValidatorCSRF($this));

		parent::__construct($plugin->getTemplateResource('authStep2.tpl'));
	}

	/**
	 * @copydoc Form::fetch()
	 */
	function fetch($request, $template = null, $display = false)
	{
		$settings = OpenIDPlugin::getOpenIDSettings($this->plugin, $this->contextId);

		$isoCodes = new IsoCodesFactory();
		$countries = [];
		foreach ($isoCodes->getCountries() as $country) {
			$countries[$country->getAlpha2()] = $country->getLocalName();
		}
		asort($countries);

		$contextData = OpenIDPlugin::getContextData($request);

		$templateMgr = TemplateManager::getManager($request);

		// The core registers the reCAPTCHA script only for its own pages.
		if (self::isCaptchaEnabled()) {
			$templateMgr->assign('recaptchaPublicKey', Config::getVar('captcha', 'recaptcha_public_key'));
			$templateMgr->addJavaScript(
				'recaptcha',
				'https://www.recaptcha.net/recaptcha/api.js?hl=' . Locale::getLocale(),
				['contexts' => ['frontend-openid-doAuthentication', 'frontend-openid-registerOrConnect']]
			);
		}

		if (self::isAltchaEnabled()) {
			FormValidatorAltcha::addAltchaJavascript($templateMgr);
			FormValidatorAltcha::insertFormChallenge($templateMgr);
		}

		$disableFields = $settings['disableFields'] ?? [];

		$openidIdentityFieldsGivenName = false;
		$openidIdentityFieldsFamilyName = false;
		$openidIdentityFieldsEmail = false;

		if (!empty($disableFields)) {
			if (array_key_exists('givenName', $disableFields) && $disableFields['givenName'] == 1) {
				$openidIdentityFieldsGivenName = true;
			}
			if (array_key_exists('familyName', $disableFields) && $disableFields['familyName'] == 1) {
				$openidIdentityFieldsFamilyName = true;
			}
			if (array_key_exists('email', $disableFields) && $disableFields['email'] == 1) {
				$openidIdentityFieldsEmail = true;
			}
		}

		// check if at least one field is disabled and assign the notification flag
		$showNotification = $openidIdentityFieldsGivenName || $openidIdentityFieldsFamilyName || $openidIdentityFieldsEmail;

		// Assign variables to the Smarty template
		$templateMgr->assign([
			'disableConnect' => $settings['disableConnect'] ?? false,
			'countries' => $countries,
			'privacyStatement' => $contextData->getPrivacyStatement(),
			'contextId' => $contextData->getId(),
			'openidIdentityFieldsGivenName' => $openidIdentityFieldsGivenName,
			'openidIdentityFieldsFamilyName' => $openidIdentityFieldsFamilyName,
			'openidIdentityFieldsEmail' => $openidIdentityFieldsEmail,
			'showOpenIdNotification' => $showNotification,
		]);

		$userFormHelper = new UserFormHelper();
		$userFormHelper->assignRoleContent($templateMgr, $request);

		return parent::fetch($request, $template, $display);
	}

	/**
	 * @copydoc Form::initData()
	 */
	function initData()
	{
		if ($this->claims !== null) {
			// Generate username if username is ORCID ID
			if ($this->claims->username && preg_match('/\d{4}-\d{4}-\d{4}-\d{4}/', $this->claims->username)) {
				$given = $this->claims->givenName ?? '';
				$family = $this->claims->familyName ?? '';
				$this->claims->username = mb_strtolower($given . $family, 'UTF-8');
			}

			$this->_data = [
				'username' => $this->claims->username,
				'givenName' => $this->claims->givenName,
				'familyName' => $this->claims->familyName,
				'email' => $this->claims->email,
				'userGroupIds' => [],
			];
		}
	}

	/**
	 * @copydoc Form::readInputData()
	 */
	function readInputData()
	{
		parent::readInputData();
		$this->readUserVars(
			[
				'username',
				'email',
				'givenName',
				'familyName',
				'affiliation',
				'country',
				'privacyConsent',
				'emailConsent',
				'register',
				'connect',
				'usernameLogin',
				'passwordLogin',
				'readerGroup',
				'reviewerGroup',
				'interests',
			]
		);

		$this->applyManagedClaims();

		// The validators read these from the form data.
		if (self::isCaptchaEnabled()) {
			$this->readUserVars(['g-recaptcha-response']);
		}

		if (self::isAltchaEnabled()) {
			$this->readUserVars(['altcha']);
		}
		// Collect the specified user group IDs into a single piece of data
		$this->setData(
			'userGroupIds',
			array_merge(
				array_keys((array)$this->getData('readerGroup')),
				array_keys((array)$this->getData('reviewerGroup'))
			)
		);
	}

	/**
	 * Put the provider's own values back over anything posted for a managed field.
	 *
	 * `disableFields` says the provider owns these fields. The form still shows
	 * them, and marking them read-only in the markup does not stop a request
	 * posted straight at registerOrConnect from carrying its own values. That is
	 * how a registration could store a name or an address the provider never
	 * sent - and keep it, because the provider's later claims are then applied
	 * to a field that already holds something the provider did not choose.
	 *
	 * The value is seeded rather than dropped from the input: these fields are
	 * required, so dropping one would only make registration impossible. A field
	 * the provider sent nothing for is left to the user, for the same reason.
	 */
	private function applyManagedClaims(): void
	{
		$request = Application::get()->getRequest();
		$contextId = OpenIDPlugin::getContextData($request)->getId();
		$settings = OpenIDPlugin::getOpenIDSettings($this->plugin, $contextId);
		$disableFields = $settings['disableFields'] ?? [];

		if (empty($disableFields)) {
			return;
		}

		$pendingLink = $request->getSession()->get(OpenIDPlugin::SESSION_PENDING_LINK);
		$claims = is_array($pendingLink) ? ($pendingLink['claims'] ?? []) : [];

		foreach (['givenName', 'familyName', 'email'] as $field) {
			if (($disableFields[$field] ?? null) == 1 && !empty($claims[$field])) {
				$this->setData($field, $claims[$field]);
			}
		}
	}

	public static function isCaptchaEnabled(): bool
	{
		return (bool) Config::getVar('captcha', 'recaptcha') && (bool) Config::getVar('captcha', 'captcha_on_register');
	}

	public static function isAltchaEnabled(): bool
	{
		return (bool) Config::getVar('captcha', 'altcha') && (bool) Config::getVar('captcha', 'altcha_on_register');
	}

	/**
	 * @copydoc Form::validate()
	 */
	function validate($callHooks = true)
	{
		$register = is_string($this->getData('register'));
		$connect = is_string($this->getData('connect'));
		if ($register) {
			$this->_data['returnTo'] = "register";
			$this->addCheck(new FormValidator($this, 'username', 'required', 'plugins.generic.openid.form.error.username.required'));
			$this->addCheck(new FormValidatorUsername($this, 'username', 'required', 'user.register.form.usernameAlphaNumeric'));
			$this->addCheck(
				new FormValidatorCustom(
					$this, 'username', 'required', 'plugins.generic.openid.form.error.usernameExists', function ($username) {
						$user = Repo::user()->getByUsername($username, true);
						return !isset($user);
					}
				)
			);

			$this->addCheck(new FormValidator($this, 'givenName', 'required', 'plugins.generic.openid.form.error.givenName.required'));
			$this->addCheck(new FormValidator($this, 'familyName', 'required', 'plugins.generic.openid.form.error.familyName.required'));
			$this->addCheck(new FormValidator($this, 'country', 'required', 'plugins.generic.openid.form.error.country.required'));
			$this->addCheck(new FormValidator($this, 'affiliation', 'required', 'plugins.generic.openid.form.error.affiliation.required'));
			$this->addCheck(new FormValidatorEmail($this, 'email', 'required', 'plugins.generic.openid.form.error.email.required'));
			$this->addCheck(
				new FormValidatorCustom(
					$this, 'email', 'required', 'plugins.generic.openid.form.error.emailExists', function ($email) {
						$user = Repo::user()->getByEmail($email, true);
						return !isset($user);
					}
				)
			);

			// Same spam checks as the core registration form.
			if (self::isCaptchaEnabled()) {
				$request = Application::get()->getRequest();
				$this->addCheck(new FormValidatorReCaptcha($this, $request->getRemoteAddr(), 'common.captcha.error.invalid-input-response', $request->getServerHost()));
			}

			if (self::isAltchaEnabled()) {
				$this->addCheck(new FormValidatorAltcha($this, Application::get()->getRequest()->getRemoteAddr(), 'common.captcha.error.invalid-input-response'));
			}

			if (OpenIDPlugin::getContextData(Application::get()->getRequest())->getPrivacyStatement()) {
				$this->addCheck(new FormValidator($this, 'privacyConsent', 'required', 'plugins.generic.openid.form.error.privacyConsent.required'));
			}

		} elseif ($connect) {
			$this->_data['returnTo'] = "connect";
			$this->addCheck(new FormValidator($this, 'usernameLogin', 'required', 'plugins.generic.openid.form.error.usernameOrEmail.required'));
			$this->addCheck(new FormValidator($this, 'passwordLogin', 'required', 'plugins.generic.openid.form.error.password.required'));
			$username = $this->getData('usernameLogin');
			$password = $this->getData('passwordLogin');
			$user = Repo::user()->getByUsername($username, true);
			if (!isset($user)) {
				$user = Repo::user()->getByEmail($username, true);
			}
			if (!isset($user)) {
				$this->addError('usernameLogin', __('plugins.generic.openid.form.error.user.not.found'));
			} elseif ($user->getDisabled()) {
				// A disabled account must not gain a provider identity.
				$this->addError('usernameLogin', __('plugins.generic.openid.form.error.user.disabled'));
			} elseif ($user->getMustChangePassword()) {
				// The password was sent to the account owner in the clear, so it must not
				// authorise a provider identity link that outlives a password change.
				$this->addError('usernameLogin', __('plugins.generic.openid.form.error.user.mustChangePassword'));
			} else {
				$valid = Validation::verifyPassword($user->getUsername(), $password, $user->getPassword(), $rehash);
				if (!$valid) {
					$this->addError('passwordLogin', __('plugins.generic.openid.form.error.invalid.credentials'));
				}
			}
		}

		return parent::validate($callHooks);
	}

	/**
	 * @copydoc Form::execute()
	 */
	function execute(...$functionArgs)
	{
		$register = is_string($this->getData('register'));
		$connect = is_string($this->getData('connect'));
		$session = Application::get()->getRequest()->getSession();
		$pendingLink = $session->get(OpenIDPlugin::SESSION_PENDING_LINK);
		$pendingLink = is_array($pendingLink) ? $pendingLink : [];

		$oauthId = $pendingLink['id'] ?? null;
		$selectedProvider = $pendingLink['provider'] ?? null;

		$result = false;
		$userClaims = null;

		if (!empty($oauthId) && !empty($selectedProvider)) {
			$userClaims = new UserClaims();
			$userClaims->id = $oauthId;

			// prevent saving one openid:ident to multiple accounts
			$userIds = Repo::user()->getCollector()
				->filterBySettings([OpenIDPlugin::getOpenIDUserSetting($selectedProvider) => $oauthId])
				->getIds();

			if ($userIds->isEmpty()) {
				$userIds = Repo::user()->getCollector()
					->filterBySettings([OpenIDPlugin::getOpenIDUserSetting($selectedProvider) => hash('sha256', $oauthId)])
					->getIds();
			}

			$claimsAreUserSupplied = false;

			if ($userIds->isEmpty()) {
				if ($register) {
					$user = $this->_registerUser();
					if (isset($user)) {
						$user->setData(OpenIDPlugin::getOpenIDUserSetting($selectedProvider), $oauthId);
						
						Repo::user()->edit($user);
						$result = true;
					}
				} elseif ($connect) {
					$userClaims->givenName = $this->getData('givenName');
					$userClaims->familyName = $this->getData('familyName');

					$username = $this->getData('usernameLogin');
					$password = $this->getData('passwordLogin');
					$user = Repo::user()->getByUsername($username, true);

					if (!isset($user)) {
						$user = Repo::user()->getByEmail($username, true);
					}
					
					// Checked again here, because execute() looks the account up itself.
					if (isset($user) && ($user->getDisabled() || $user->getMustChangePassword())) {
						$user = null;
					}

					if (isset($user) && Validation::verifyPassword($user->getUsername(), $password, $user->getPassword(), $rehash)) {
						$result = true;
					}

					$claimsAreUserSupplied = true;
				}

				if ($result && isset($user)) {
					$session->forget(OpenIDPlugin::SESSION_PENDING_LINK);

					$encodedIdToken = $session->get(OpenIDPlugin::ID_TOKEN_NAME);

					$contextData = OpenIDPlugin::getContextData(Application::get()->getRequest());

					OpenIDHandler::updateUserDetails($this->plugin, $userClaims, $user, $contextData, $selectedProvider, true, $claimsAreUserSupplied);
					$reason = null;
					Validation::registerUserSession($user, $reason);

					$session = Application::get()->getRequest()->getSession();
					$session->put(OpenIDPlugin::ID_TOKEN_NAME, $encodedIdToken);
				}
			}
		}
		parent::execute(...$functionArgs);

		return $result;
	}


	/**
	 * This function registers a new User if no user exists with the given username, email or openid::{provider_name}!
	 */
	private function _registerUser(): ?User
	{
		$user = Repo::user()->newDataObject();
		$user->setUsername($this->getData('username'));
		
		$contextData = OpenIDPlugin::getContextData(Application::get()->getRequest());

		$sitePrimaryLocale = $contextData->getPrimaryLocale();
		$currentLocale = Locale::getLocale();

		$user->setGivenName($this->getData('givenName'), $currentLocale);
		$user->setFamilyName($this->getData('familyName'), $currentLocale);
		$user->setEmail($this->getData('email'));
		$user->setCountry($this->getData('country'));
		$user->setAffiliation($this->getData('affiliation'), $currentLocale);

		if ($sitePrimaryLocale != $currentLocale) {
			$user->setGivenName($this->getData('givenName'), $sitePrimaryLocale);
			$user->setFamilyName($this->getData('familyName'), $sitePrimaryLocale);
			$user->setAffiliation($this->getData('affiliation'), $sitePrimaryLocale);
		}

		$user->setDateRegistered(Core::getCurrentDate());
		$user->setInlineHelp(1);
		
		$generatedPassword = base64_encode(random_bytes(16));

		// Hash the generated password
		$hashedPassword = Validation::encryptCredentials($this->getData('username'), $generatedPassword);

		// Store the hash on the user
		$user->setPassword($hashedPassword);

		$user->setData(OpenIDPlugin::USER_OPENID_GENERATED_PASSWORD_SETTING, true);

		Repo::user()->add($user);
		
		if ($user->getId()) {
			// Insert the user interests
			Repo::userInterest()->setInterestsForUser($user, $this->getData('interests'));

			// Save the selected roles or assign the Reader role if none selected
			if ($contextData->IsInContext() && !$this->getData('reviewerGroup')) {
				$defaultReaderGroups = UserGroup::IsDefault(true)
					->withContextIds([$contextData->getId()])
					->withRoleIds([Role::ROLE_ID_READER])
					->get();
				
				if ($defaultReaderGroups->isNotEmpty()) {
					$defaultReaderGroup = $defaultReaderGroups->first();
					Repo::userGroup()->assignUserToGroup($user->getId(), $defaultReaderGroup->id);
				}
			} else {
				$userFormHelper = new UserFormHelper();
				$userFormHelper->saveRoleContent($this, $user);
			}
		} else {
			$user = null;
		}

		return $user;
	}
}
