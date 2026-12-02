<?php

namespace CornellCustomDev\LaravelStarterKit\CUAuth\Tests\Feature\Concerns;

use CornellCustomDev\LaravelStarterKit\CUAuth\Saml\CertStore;

trait WritesIdpSettings
{
    /**
     * Write IdP settings in the shape SamlIdentityManager reads from idp_<key>.json.
     */
    protected function writeIdpSettings(string $key, string $entityId): void
    {
        app(CertStore::class)->put(CertStore::idpSettingsFilename($key), json_encode([
            'entityId' => $entityId,
            'singleSignOnService' => ['url' => "$entityId/sso"],
            'x509cert' => "test-$key-idp-cert-contents",
        ]));
    }
}
