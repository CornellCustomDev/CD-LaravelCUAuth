# SAML key storage (php-saml)

`php artisan cu-auth:generate-keys` creates the SP key pair (`sp_key.pem`, `sp_cert.pem`) and downloads the IdP 
certificate or IdP settings files. It keeps any of these files that already exist.

## Location

| Setting          | Default | Meaning                                |
|------------------|---------|----------------------------------------|
| `SAML_CERT_DISK` | `local` | A disk in `config/filesystems.php`     |
| `SAML_CERT_PATH` | `keys`  | The path of the files within that disk |

In a standard Laravel installation, the default local disk is `storage/app/private`.

The disk holds the SP private key, so it must be private. The package refuses a disk with `'visibility' => 'public'` 
and a local directory within `public/` or `storage/app/public`. It cannot check how a bucket is set up at the storage 
provider.

The files are read during SAML requests only (login, the return from the IdP, and the metadata page).

## Container deployments

Containers start with an empty filesystem, so `cu-auth:generate-keys` creates a new SP key pair on every deploy. The SP 
certificate is part of the metadata registered with the IdP, so a new key pair breaks login until the registration is 
updated. There are two ways to keep a stable SP:

- **A durable disk.** Set `SAML_CERT_DISK` to a disk that persists between deploys, such as a private bucket. Create 
  the SP key pair there once, by running `cu-auth:generate-keys` or by uploading `sp_key.pem` and `sp_cert.pem`. Two 
  first runs at the same time on an empty disk can each generate a key pair.
- **Secrets.** Store `sp_key.pem` and `sp_cert.pem` as secrets, and write them to the cert path before 
  `cu-auth:generate-keys` runs.

## Upgrading to 2.0

Before 2.0, the files were in `storage/app/keys`, or in `SAML_CERT_PATH` within `storage/`. They are not looked for 
there any more. If `cu-auth:generate-keys` does not find the SP key pair, it creates a new one, which may break login 
until the IdP registration is updated. So move the files before deploying 2.0.

In both cases below, if `config/cu-auth.php` or `config/php-saml-toolkit.php` were published, replace them and 
transfer any values that were changed locally. A published `config/cu-auth.php` from 1.x has `cert-path`, which is now 
ignored, and a published `config/php-saml-toolkit.php` reads the key files from the old location:

```bash
php artisan vendor:publish --tag=starterkit:cu-auth-config --force
php artisan vendor:publish --tag=starterkit:php-saml-toolkit-config --force
```

### With the default cert path

The files are in `storage/app/keys`.

1. Replace the published configs (above).
2. Move the files to the new default location:
   ```bash
   mv storage/app/keys storage/app/private/keys
   ```

### With a custom cert path

`SAML_CERT_PATH` is set, or `cert-path` was changed in `config/cu-auth.php`.

1. Replace the published configs (above). `cert-path` is now `cert_path`, a path within the `local` disk and not 
   within `storage/`.
2. Move the files to `storage/app/private/keys` and remove `SAML_CERT_PATH`. To keep them somewhere else, set 
   `SAML_CERT_DISK` and `SAML_CERT_PATH` as in [Location](#location).
3. If a build script writes `sp_key.pem` and `sp_cert.pem` to the previous path, change it to write to the new one.
