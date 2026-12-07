<?php

/**
 * @file classes/UserClaims.php
 *
 * Copyright (c) 2024 Simon Fraser University
 * Copyright (c) 2024 John Willinsky
 * Distributed under the GNU GPL v3. For full terms see the file LICENSE.
 *
 * @brief UserClaims Data Class.
 */

namespace APP\plugins\generic\openid\classes;

class UserClaims
{
    public ?string $id = null;
    public ?string $email = null;
    public ?string $username = null;
    public ?string $givenName = null;
    public ?string $familyName = null;
    public ?bool $emailVerified = null;

    /**
     * Merge claims from another source into this object.
     * Non-null values in the new claims take precedence.
     */
    public function merge(UserClaims $other): void
    {
        foreach (get_object_vars($other) as $key => $value) {
            if ($value !== null) {
                $this->$key = $value;
            }
        }
    }

    /**
     * Check if all required claims are complete.
     */
    public function isComplete(): bool
    {
        return $this->id !== null && $this->email !== null && $this->username !== null && $this->givenName !== null && $this->familyName !== null && $this->emailVerified !== null;
    }

    /**
     * Check if claims exist.
     */
    public function isEmpty(): bool
    {
        return $this->id === null;
    }

    /**
     * Set the Claims values from an array.
     *
     * A claim does not always arrive as a string. Any Keycloak mapper marked
     * "multivalued" sends a single value as a one-element array, and so do
     * SAML-to-OIDC proxies as a rule; some providers send a numeric identifier
     * as a JSON number. Assigned straight to a typed property, each of those
     * raises a TypeError - which is an Error, not an Exception, so no catch in
     * this plugin sees it and the user is answered with HTTP 500. The userinfo
     * body can also decode to null when something in front of the endpoint
     * answers 200 with HTML, which is why the parameter is nullable.
     */
    public function setValues(?array $claimsParams): void
    {
        $claimsParams = $claimsParams ?? [];

        $this->id = self::asString($claimsParams['sub'] ?? null);
        $this->email = self::asString($claimsParams['email'] ?? null);
        $this->username = self::asString($claimsParams['preferred_username'] ?? null);
        $this->givenName = self::asString($claimsParams['given_name'] ?? null);
        $this->familyName = self::asString($claimsParams['family_name'] ?? null);
        $this->emailVerified = self::asBool($claimsParams['email_verified'] ?? null);
    }

    /**
     * Reduce a claim to one string, or to null when it cannot be one.
     *
     * An empty claim becomes null rather than an empty string, so that a blank
     * value in the id_token no longer counts as present and no longer hides the
     * value the userinfo endpoint would have supplied.
     */
    private static function asString($value): ?string
    {
        if (is_array($value)) {
            $value = count($value) ? reset($value) : null;
        }

        if ($value === null || is_bool($value) || !is_scalar($value)) {
            return null;
        }

        $value = trim((string) $value);

        return $value === '' ? null : $value;
    }

    /**
     * Read a boolean claim that may have arrived as a string or an array.
     */
    private static function asBool($value): ?bool
    {
        if (is_array($value)) {
            $value = count($value) ? reset($value) : null;
        }

        if ($value === null || !is_scalar($value)) {
            return null;
        }

        if (is_bool($value)) {
            return $value;
        }

        return filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
    }
}
