<?php

namespace CornellCustomDev\LaravelStarterKit\CUAuth\Tests\Feature;

use CornellCustomDev\LaravelStarterKit\CUAuth\Managers\SamlIdentityManager;
use CornellCustomDev\LaravelStarterKit\CUAuth\Saml\CertStore;
use Exception;
use Illuminate\Contracts\Filesystem\Filesystem;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Storage;
use Mockery;

class CertStoreTest extends FeatureTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        $this->deleteKeys();
    }

    protected function tearDown(): void
    {
        $this->deleteKeys();
        parent::tearDown();
    }

    private function deleteKeys(): void
    {
        File::deleteDirectory(storage_path('app/private/keys'));
    }

    public function testDefaultsToKeysOnTheLocalDisk()
    {
        $certStore = new CertStore;
        $this->assertSame('local', config('cu-auth.cert_disk'));
        $this->assertSame('keys', config('cu-auth.cert_path'));

        $certStore->put(CertStore::IDP_CERT, 'first');
        $this->assertSame('first', File::get(storage_path('app/private/keys/idp_cert.pem')));
        $this->assertSame('first', $certStore->get(CertStore::IDP_CERT));

        // A file changed on the server is read as it is now.
        File::put(storage_path('app/private/keys/idp_cert.pem'), 'second');
        $this->assertSame('second', $certStore->get(CertStore::IDP_CERT));
    }

    public function testGenerateKeysAndSamlSettingsUseConfiguredDisk()
    {
        $disk = $this->useCertDisk();

        $this->artisan('cu-auth:generate-keys')->assertSuccessful();

        $disk->assertExists(['saml/sp_key.pem', 'saml/sp_cert.pem', 'saml/idp_cert.pem']);
        $this->assertDirectoryDoesNotExist(storage_path('app/private/keys'));

        // Key material is read when the settings are assembled, not held in config.
        $this->assertSame('', config('php-saml-toolkit.sp.x509cert'));
        $this->assertSame('', config('php-saml-toolkit.sp.privateKey'));
        $manager = new SamlIdentityManager;
        $this->assertStringContainsString('X509Certificate', $manager->getMetadata());
        $this->assertStringContainsString('SAMLRequest=', $manager->getSsoUrl('/'));
    }

    public function testGenerateKeysKeepsSpKeyPairOnConfiguredDisk()
    {
        $disk = $this->useCertDisk();
        $disk->put('saml/sp_key.pem', 'existing key');
        $disk->put('saml/sp_cert.pem', 'existing cert');

        $this->artisan('cu-auth:generate-keys')
            ->expectsOutputToContain('Service provider key pair already exists.')
            ->assertSuccessful();

        $this->assertSame('existing key', $disk->get('saml/sp_key.pem'));
        $this->assertSame('existing cert', $disk->get('saml/sp_cert.pem'));
        $this->assertSame('test-cornell-idp-cert-contents', $disk->get('saml/idp_cert.pem'));
    }

    public function testGenerateKeysStoresSelectionIdpSettingsOnConfiguredDisk()
    {
        $disk = $this->useCertDisk();
        config(['cu-auth.idp_selection_mode' => 'page']);

        $this->artisan('cu-auth:generate-keys')->assertSuccessful();

        $disk->assertExists(['saml/idp_cornell.json', 'saml/idp_weill.json']);
        $disk->assertMissing('saml/idp_cert.pem');
        $this->assertSame('https://weill.test/idp', (new SamlIdentityManager)->idpSettings('https://weill.test/idp')['entityId']);
    }

    public function testFilesAreReadFromTheDiskEachTime()
    {
        $disk = $this->useCertDisk();
        $certStore = new CertStore;
        $disk->put('saml/sp_cert.pem', 'first');
        $this->assertSame('first', $certStore->get(CertStore::SP_CERT));

        // Replaced on the disk directly, as when keys are generated once and uploaded
        $disk->put('saml/sp_cert.pem', 'second');
        $this->assertSame('second', $certStore->get(CertStore::SP_CERT));

        $certStore->delete(CertStore::SP_CERT);
        $this->assertNull($certStore->get(CertStore::SP_CERT));
    }

    public function testEmptyFileIsReadAsMissing()
    {
        $disk = $this->useCertDisk();
        $disk->put('saml/sp_key.pem', '');
        $this->assertNull((new CertStore)->get(CertStore::SP_KEY));

        config(['cu-auth.cert_disk' => 'local', 'cu-auth.cert_path' => 'keys']);
        (new CertStore)->put(CertStore::SP_KEY, '');
        $this->assertNull((new CertStore)->get(CertStore::SP_KEY));
    }

    public function testMissingFileOnADiskThatThrowsIsNull()
    {
        config([
            'cu-auth.cert_disk' => 'throwing',
            'cu-auth.cert_path' => 'app/keys',
            'filesystems.disks.throwing' => ['driver' => 'local', 'root' => storage_path(), 'throw' => true],
        ]);

        $this->assertNull((new CertStore)->get(CertStore::SP_KEY));
        $this->assertFalse((new CertStore)->exists(CertStore::SP_KEY));
    }

    public function testEmptyCertDiskIsTheLocalDisk()
    {
        // As with SAML_CERT_DISK= in .env; not the default disk, which may be public
        config(['cu-auth.cert_disk' => '', 'filesystems.default' => 'public']);

        (new CertStore)->put(CertStore::IDP_CERT, 'contents');
        $this->assertFileExists(storage_path('app/private/keys/idp_cert.pem'));
    }

    public function testMissingFilesAreNullAndFailSamlSettings()
    {
        $this->useCertDisk();
        $certStore = new CertStore;

        $this->assertFalse($certStore->exists(CertStore::SP_KEY));
        $this->assertNull($certStore->get(CertStore::SP_KEY));
        $this->assertNull($certStore->get(CertStore::IDP_CERT_MULTI));

        $this->expectExceptionMessage('Invalid SAML settings');
        (new SamlIdentityManager)->getSsoUrl('/');
    }

    public function testPublicDiskIsRefused()
    {
        $disk = $this->useCertDisk();
        config(['filesystems.disks.s3.visibility' => 'public']);

        $this->assertPublicLocationIsRefused();
        $disk->assertDirectoryEmpty('/');
    }

    public function testLocalDiskInAPublicDirectoryIsRefused()
    {
        // Laravel's "public" disk, served at /storage
        config([
            'cu-auth.cert_disk' => 'public',
            'filesystems.disks.public' => ['driver' => 'local', 'root' => storage_path('app/public')],
        ]);
        $this->assertPublicLocationIsRefused();

        // A disk in the web root
        config(['filesystems.disks.public.root' => public_path('keys')]);
        $this->assertPublicLocationIsRefused();

        // A private disk, with a path that leads to its public directory
        config(['filesystems.disks.public.root' => storage_path('app'), 'cu-auth.cert_path' => 'public/keys']);
        $this->assertPublicLocationIsRefused();

        $this->assertDirectoryDoesNotExist(storage_path('app/public/keys'));

        // Next to a public directory is not within it.
        config(['cu-auth.cert_path' => 'public-keys']);
        $this->assertFalse((new CertStore)->exists(CertStore::SP_KEY));
    }

    public function testDotSegmentsInThePathAreRefused()
    {
        // Paths that would resolve to storage/app/public/keys after the public check
        config([
            'cu-auth.cert_disk' => 'app',
            'filesystems.disks.app' => ['driver' => 'local', 'root' => storage_path('app')],
        ]);
        foreach (['./public/keys', 'private/../public/keys', '..'] as $certPath) {
            config(['cu-auth.cert_path' => $certPath]);
            $this->assertLocationIsRefused('segments');
        }
        $this->assertDirectoryDoesNotExist(storage_path('app/public/keys'));

        // In the root of a local disk
        config(['cu-auth.cert_path' => 'keys', 'filesystems.disks.app.root' => storage_path('app/private/../public')]);
        $this->assertLocationIsRefused('segments');

        // On other disks
        $this->useCertDisk(certPath: 'saml/../keys');
        $this->assertLocationIsRefused('segments');

        // Dots within a name are not segments.
        $disk = $this->useCertDisk(certPath: 'saml.keys/v1..2');
        (new CertStore)->put(CertStore::IDP_CERT, 'contents');
        $disk->assertExists('saml.keys/v1..2/idp_cert.pem');
    }

    public function testFailedDeleteIsAnError()
    {
        config(['cu-auth.cert_disk' => 's3', 'cu-auth.cert_path' => 'saml']);
        $disk = Mockery::mock(Filesystem::class);
        $disk->shouldReceive('delete')->with('saml/idp_cert_multi.json')->andReturn(false);
        Storage::shouldReceive('disk')->with('s3')->andReturn($disk);

        $this->expectExceptionMessage('Unable to delete idp_cert_multi.json');
        (new CertStore)->delete(CertStore::IDP_CERT_MULTI);
    }

    private function assertPublicLocationIsRefused(): void
    {
        $this->assertLocationIsRefused('cannot be kept in a public location');
    }

    private function assertLocationIsRefused(string $message): void
    {
        foreach ([
            fn (CertStore $certStore) => $certStore->put(CertStore::SP_KEY, 'private key contents'),
            fn (CertStore $certStore) => $certStore->get(CertStore::SP_KEY),
            fn (CertStore $certStore) => $certStore->exists(CertStore::SP_KEY),
        ] as $operation) {
            try {
                $operation(new CertStore);
                $this->fail('Expected an exception for the cert location.');
            } catch (Exception $e) {
                $this->assertStringContainsString($message, $e->getMessage());
            }
        }
    }

    /**
     * Keep the SAML files on a fake "s3" disk.
     */
    private function useCertDisk(string $certPath = 'saml'): Filesystem
    {
        config([
            'cu-auth.cert_disk' => 's3',
            'cu-auth.cert_path' => $certPath,
        ]);

        return Storage::fake('s3');
    }
}
