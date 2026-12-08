{**
 * templates/user/apiProfileForm.tpl
 *
 * Copyright (c) 2020 Leibniz Institute for Psychology Information (https://leibniz-psychology.org/)
 * Copyright (c) 2026 Simon Fraser University
 * Copyright (c) 2026 John Willinsky
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * Inherits the core form and marks the fields the provider owns.
 *
 * Kept in step with the core template of the same name. The application this
 * release targets has no hook on this form, so the notice and the read-only
 * inputs are carried here instead.
 *}

<script>
	$(function() {ldelim}
		// Attach the form handler.
		$('#apiProfileForm').pkpHandler('$.pkp.controllers.form.AjaxFormHandler');
	{rdelim});
</script>

<form class="pkp_form" id="apiProfileForm" method="post" action="{url op="saveAPIProfile"}" enctype="multipart/form-data">
	{csrf}

	{include file="controllers/notification/inPlaceNotification.tpl" notificationId="apiProfileNotification"}

	{if $openIdApiKeyDisabledField}
		<p class="cmp_notification">{translate key="plugins.generic.openid.disables.fields.info.api"}</p>
	{/if}


	{fbvFormSection title="user.apiKey"}
		{if !$apiKey}{assign var=apiKey value="common.none"|translate}{/if}
		{fbvElement id=apiKey type="text" readonly="true" inline=true value=$apiKey size=$fbvStyles.size.MEDIUM}
		{if !$apiSecretMissing && !$openIdApiKeyDisabledField}
			{fbvElement id=apiKeyAction type="hidden" readonly="true" value=$apiKeyAction}
			<button
				type="submit"
				{if $apiKeyAction === \PKP\user\form\APIProfileForm::API_KEY_DELETE}
					onClick="return confirm({translate|json_encode|escape key='user.apiKey.remove.confirmation.message'})"
					class="pkpButton pkp_button_offset"
				{else}
					class="pkp_button pkp_button_primary"
				{/if}
			>
				{translate key=$apiKeyActionTextKey}
			</button>
		{/if}
		<p>
			{translate key=($apiKeyAction === \PKP\user\form\APIProfileForm::API_KEY_NEW) ? "user.apiKey.generateWarning" : "user.apiKey.removeWarning"}
		</p>
	{/fbvFormSection}

	<p>
		{capture assign="privacyUrl"}
			{url router=PKP\core\PKPApplication::ROUTE_PAGE page="about" op="privacy"}
		{/capture}
		{translate key="user.privacyLink" privacyUrl=$privacyUrl}
	</p>
</form>
