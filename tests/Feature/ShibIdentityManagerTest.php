<?php

namespace CornellCustomDev\LaravelStarterKit\CUAuth\Tests\Feature;

use CornellCustomDev\LaravelStarterKit\CUAuth\Events\CUAuthenticated;
use CornellCustomDev\LaravelStarterKit\CUAuth\Http\Controllers\AuthController;
use CornellCustomDev\LaravelStarterKit\CUAuth\Listeners\AuthorizeUser;
use CornellCustomDev\LaravelStarterKit\CUAuth\Managers\ShibIdentityManager;
use CornellCustomDev\LaravelStarterKit\CUAuth\Middleware\CUAuth;
use Illuminate\Contracts\Http\Kernel as HttpKernel;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use Orchestra\Testbench\Attributes\DefineRoute;
use PHPUnit\Framework\Attributes\DataProvider;

class ShibIdentityManagerTest extends FeatureTestCase
{
    /**
     * Simple implementation of CUAuthenticated listener.
     */
    private function addCUAuthenticatedListener(bool $authorized = true): void
    {
        Event::listen(CUAuthenticated::class, function (CUAuthenticated $event) use ($authorized) {
            if ($authorized) {
                auth()->login($this->getTestUser($event->remoteUser));
            } elseif (auth()->check()) {
                auth()->logout();
            }
        });
    }

    /**
     * Get a request with Apache mod_shib authentication set (or null).
     */
    private function getApacheAuthRequest($remote_user = null): Request
    {
        config(['cu-auth.apache_shib_user_variable' => 'REMOTE_USER_TEST']);

        $request = new Request;
        $request->setLaravelSession(app('session.store'));
        if ($remote_user !== null) {
            $request->server->set('REMOTE_USER_TEST', $remote_user);
        }
        // Mock HTTPS
        $request->server->set('HTTPS', 'on');

        return $request;
    }

    /**
     * Remote user is NOT authenticated by Apache mod_shib.
     */
    public function testRedirectsUnauthenticatedRemoteUser()
    {
        $this->addCUAuthenticatedListener();
        $request = $this->getApacheAuthRequest();

        $response = (new AuthController(new ShibIdentityManager))
            ->login($request);

        $this->assertTrue($response->isRedirect());
        $this->assertStringContainsString(ShibIdentityManager::SHIB_LOGIN_URL, $response->getTargetUrl());
    }

    /**
     * Remote user is authenticated by Apache mod_shib.
     */
    public function testAuthenticatesRemoteUser()
    {
        $this->addCUAuthenticatedListener();
        $request = $this->getApacheAuthRequest('new-user');
        $request->query->set('redirect_url', '/test');
        $redirect_url = route('cu-auth.sso-acs', ['redirect_url' => secure_url('/test')]);

        $response = (new AuthController(new ShibIdentityManager))
            ->login($request);

        $this->assertTrue($response->isRedirect());
        $targetUrl = $response->getTargetUrl();
        $this->assertStringContainsString(urlencode($redirect_url), $targetUrl);
    }

    public function testLogsOutRemoteUser()
    {
        $user = $this->getTestUser();
        auth()->login($user);
        $request = $this->getApacheAuthRequest($user->email);
        $request->query->set('return', '/test');

        $response = (new AuthController(new ShibIdentityManager))
            ->logout($request);

        $this->assertTrue($response->isRedirect());
        $this->assertStringContainsString(ShibIdentityManager::SHIB_LOGOUT_URL, $response->getTargetUrl());
        $this->assertStringContainsString(urlencode('/test'), $response->getTargetUrl());
    }

    /**
     * Remote user is authenticated but not authorized.
     */
    public function testCanFailAuthorizing()
    {
        config(['cu-auth.require_local_user' => true]);
        $this->addCUAuthenticatedListener(authorized: false);
        $request = $this->getApacheAuthRequest('new-user');
        $identityManager = $this->createStub(ShibIdentityManager::class);
        $identityManager->method('hasRemoteIdentity')->willReturn(true);

        $response = (new CUAuth($identityManager))
            ->handle($request, fn () => response('OK'));

        $this->assertTrue($response->isForbidden());
    }

    /**
     * Local user is NOT authenticated.
     */
    public function testCanFailAuthenticatingLocalUser()
    {
        config(['cu-auth.allow_local_login' => true]);

        $response = (new CUAuth(new ShibIdentityManager))
            ->handle(new Request, fn () => response('OK'));

        $this->assertTrue($response->isRedirect());
    }

    /**
     * Local user is authenticated.
     */
    public function testAuthenticatesLocalUser()
    {
        $identityManager = new ShibIdentityManager;
        config(['cu-auth.allow_local_login' => true]);
        auth()->login($this->getTestUser());

        $response = (new CUAuth($identityManager))
            ->handle(new Request, fn () => response('OK'));

        $this->assertTrue($response->isOk());
    }

    /**
     * Routes for auth testing.
     */
    protected static function usesAuthRoutes($router): void
    {
        $router->get('/test/require-cu-auth', fn () => 'OK')->name('test.require-cu-auth')
            ->middleware(CUAuth::class);
        $router->get('/test/require-auth', fn () => 'OK')->name('test.require-auth')
            ->middleware('auth');
        // Laravel requires a route named "login" in auth login workflow.
        $router->get('/test/login', fn () => 'OK')->name('login');
        // Fake shibboleth login url route.
        $router->get(ShibIdentityManager::SHIB_LOGIN_URL, fn () => 'ShibUrl');
    }

    #[DefineRoute('usesAuthRoutes')]
    public function testRoutesAreProtected()
    {
        $this->get(route('test'))->assertOk();
        $this->get(route('test.require-auth'))->assertRedirect('/test/login');
        $this->followingRedirects()->get(route('test.require-cu-auth'))->assertSee('ShibUrl');
    }

    #[DefineRoute('usesAuthRoutes')]
    public function testRouteIsProtectedForRemoteUser()
    {
        $this->addCUAuthenticatedListener();
        config(['cu-auth.apache_shib_user_variable' => 'REMOTE_USER_TEST']);

        // No user is authenticated.
        $this->followingRedirects()->get(route('test.require-cu-auth'))->assertSee('ShibUrl');

        // Remote user is authenticated.
        $this->withServerVariables(['REMOTE_USER_TEST' => 'new-user']);
        $this->followingRedirects()->get(route('test.require-cu-auth'))->assertOk();
    }

    #[DefineRoute('usesAuthRoutes')]
    public function testRouteIsProtectedForProductionRemoteUser()
    {
        $this->addCUAuthenticatedListener();
        config(['cu-auth.remote_user_override' => 'new-user']);

        // Override does not work in production environment.
        $this->app->detectEnvironment(fn () => 'production');
        $this->followingRedirects()->get(route('test.require-cu-auth'))->assertSee('ShibUrl');

        // Override works in local environment.
        $this->app->detectEnvironment(fn () => 'local');
        $this->followingRedirects()->get(route('test.require-cu-auth'))->assertOk();
    }

    #[DefineRoute('usesAuthRoutes')]
    public function testRouteIsProtectedForLocalUser()
    {
        config(['cu-auth.apache_shib_user_variable' => 'REMOTE_USER_TEST']);
        config(['cu-auth.allow_local_login' => true]);

        // No user is authenticated.
        $this->followingRedirects()->get(route('test.require-cu-auth'))->assertSee('ShibUrl');

        // Local user is authenticated.
        $this->actingAs($this->getTestUser());
        $this->get(route('test.require-cu-auth'))->assertOk();
    }

    /**
     * Routes for testing CUAuth applied to the whole "web" middleware group,
     * which also puts it in front of the package's own SSO routes.
     */
    protected static function usesCUAuthOnWebGroup($router): void
    {
        app(HttpKernel::class)->appendMiddlewareToGroup('web', CUAuth::class);
        $router->get('/test/web', fn () => 'OK')->name('test.web')->middleware('web');
    }

    public static function ssoRouteProvider(): array
    {
        return [
            'sso-login' => ['cu-auth.sso-login', ShibIdentityManager::SHIB_LOGIN_URL],
            'sso-logout' => ['cu-auth.sso-logout', ShibIdentityManager::SHIB_LOGOUT_URL],
            'sso-acs' => ['cu-auth.sso-acs', '/test/web'],
            'sso-metadata' => ['cu-auth.sso-metadata', null],
            'shibboleth-login (legacy)' => ['cu-auth.shibboleth-login', ShibIdentityManager::SHIB_LOGIN_URL],
            'shibboleth-logout (legacy)' => ['cu-auth.shibboleth-logout', ShibIdentityManager::SHIB_LOGOUT_URL],
        ];
    }

    /**
     * SSO routes pass through CUAuth instead of looping back to the login route.
     */
    #[DataProvider('ssoRouteProvider')]
    #[DefineRoute('usesCUAuthOnWebGroup')]
    public function testSsoRoutesPassThroughCUAuth(string $routeName, ?string $expectedRedirectPath)
    {
        $url = Str::replaceFirst('http://', 'https://', route($routeName, ['redirect_url' => '/test/web']));

        $response = $this->get($url);

        // Reaching the AuthController means CUAuth let the request through.
        if ($expectedRedirectPath === null) {
            $response->assertNotFound()->assertSee('Metadata not available.');
        } else {
            $response->assertRedirect();
            $this->assertSame($expectedRedirectPath, parse_url($response->headers->get('Location'), PHP_URL_PATH));
        }
    }

    /**
     * Other routes in the same middleware group are still protected.
     */
    #[DefineRoute('usesCUAuthOnWebGroup')]
    public function testWebGroupRoutesAreProtectedByCUAuth()
    {
        $this->get('https://localhost/test/web')
            ->assertRedirect(route('cu-auth.sso-login', ['redirect_url' => 'https://localhost/test/web']));
    }

    /**
     * Routes for an app whose "login" route is protected by CUAuth, the target of Laravel's auth middleware.
     */
    protected static function usesCUAuthLoginRoute($router): void
    {
        $router->get('/test/login', fn () => 'OK')->name('login')->middleware(['web', CUAuth::class]);
        $router->get('/test/web', fn () => 'OK')->name('test.web')->middleware(['web', CUAuth::class]);
        $router->get('/test/require-auth', fn () => 'OK')->name('test.require-auth')->middleware(['web', 'auth']);
    }

    /**
     * A page guarded only by Laravel's auth middleware is reached after one trip through SSO.
     */
    #[DefineRoute('usesCUAuthLoginRoute')]
    public function testSsoReturnsToAuthProtectedPageAsLocalUser()
    {
        config(['cu-auth.require_local_user' => true]);
        config(['cu-auth.apache_shib_user_variable' => 'REMOTE_USER_TEST']);
        $user = $this->getTestUser();
        $user->save();
        Event::listen(CUAuthenticated::class, fn () => auth()->login($user));
        $page = 'https://localhost/test/require-auth';

        $this->get($page)->assertRedirect('https://localhost/test/login');
        $this->get('https://localhost/test/login')
            ->assertRedirect(route('cu-auth.sso-login', ['redirect_url' => $page]));

        // The IdP's cross-site POST to sso/acs arrives without the session cookie.
        $this->flushSession();
        $this->withServerVariables(['REMOTE_USER_TEST' => 'abc123'])
            ->get(route('cu-auth.sso-acs', ['redirect_url' => $page]))
            ->assertRedirect($page);

        $this->assertAuthenticatedAs($user);

        // Drop the guard's cached user, so the page must restore the login from the session.
        $this->app['auth']->forgetGuards();
        $this->get($page)->assertOk();
    }

    /**
     * ACS without a remote identity does not ask the app to log in a local user.
     */
    public function testSsoReturnWithoutRemoteIdentityDoesNotLogInLocalUser()
    {
        config(['cu-auth.require_local_user' => true]);
        config(['cu-auth.apache_shib_user_variable' => 'REMOTE_USER_TEST']);
        Event::listen(CUAuthenticated::class, AuthorizeUser::class);

        $this->get(route('cu-auth.sso-acs', ['redirect_url' => '/test']))
            ->assertRedirect(secure_url('/test'));

        $this->assertGuest();
    }

    public function testSsoReturnDoesNotLogInLocalUserUnlessRequired()
    {
        config(['cu-auth.apache_shib_user_variable' => 'REMOTE_USER_TEST']);
        Event::listen(CUAuthenticated::class, fn () => auth()->login($this->getTestUser()));

        $this->withServerVariables(['REMOTE_USER_TEST' => 'abc123'])
            ->get(route('cu-auth.sso-acs', ['redirect_url' => '/test']))
            ->assertRedirect(secure_url('/test'));

        $this->assertGuest();
    }

    #[DefineRoute('usesCUAuthLoginRoute')]
    public function testLoginRouteReturnsToIntendedUrlAfterSso()
    {
        $this->withSession(['url.intended' => 'https://localhost/admin'])
            ->get('https://localhost/test/login')
            ->assertRedirect(route('cu-auth.sso-login', ['redirect_url' => 'https://localhost/admin']))
            ->assertSessionMissing('url.intended');
    }

    #[DefineRoute('usesCUAuthLoginRoute')]
    public function testLoginRouteReturnsToItselfWithoutIntendedUrl()
    {
        $this->get('https://localhost/test/login')
            ->assertRedirect(route('cu-auth.sso-login', ['redirect_url' => 'https://localhost/test/login']));
    }

    #[DefineRoute('usesCUAuthLoginRoute')]
    public function testOtherRoutesIgnoreIntendedUrl()
    {
        $this->withSession(['url.intended' => 'https://localhost/admin'])
            ->get('https://localhost/test/web')
            ->assertRedirect(route('cu-auth.sso-login', ['redirect_url' => 'https://localhost/test/web']));
    }

    public function testRouteIsProtectedWithoutUserLookup()
    {
        config(['cu-auth.remote_user_override' => 'new-user']);

        // Require an authenticated user.
        $this->addCUAuthenticatedListener(authorized: false);
        $request = $this->getApacheAuthRequest('new-user');

        $identityManager = $this->createStub(ShibIdentityManager::class);
        $identityManager->method('hasRemoteIdentity')->willReturn(true);
        $response = (new CUAuth($identityManager))->handle($request, fn () => response('OK'));

        $this->assertTrue($response->isOk());
    }

    public function testShibIdentity()
    {
        $shib = (new ShibIdentityManager)->retrieveIdentity([
            'Shib_Identity_Provider' => 'https://shibidp-test.cit.cornell.edu/idp/shibboleth',
            'uid' => 'netid',
            'mail' => 'netid@cornell.edu',
        ]);

        $this->assertTrue($shib->isCornellIdP());
        $this->assertFalse($shib->isWeillIdP());
        $this->assertEquals('netid', $shib->uniqueUid());
        $this->assertEquals('netid@cornell.edu', $shib->email());
    }

    public function testRetrieveIdentityFromServer()
    {
        $identityManager = new ShibIdentityManager;
        $request = $this->getApacheAuthRequest('new-user');
        $remoteIdentity = $identityManager->retrieveIdentity(request: $request);

        $this->assertEquals('new-user', $remoteIdentity->id());
    }

    public function testShibWeillIdentity()
    {
        $shib = (new ShibIdentityManager)->retrieveIdentity([
            'Shib_Identity_Provider' => 'https://login-test.weill.cornell.edu/idp',
            'uid' => 'cwid',
            'mail' => 'cwid@med.cornell.edu',
        ]);

        $this->assertFalse($shib->isCornellIdP());
        $this->assertTrue($shib->isWeillIdP());
        $this->assertEquals('cwid_w', $shib->uniqueUid());
        $this->assertEquals('cwid@med.cornell.edu', $shib->email());
    }

    public function testShibNames()
    {
        $identityManager = new ShibIdentityManager;
        $shib = $identityManager->retrieveIdentity([
            'uid' => 'netid',
            'displayName' => 'Test User',
        ]);
        $this->assertEquals('Test User', $shib->name());

        $shib = $identityManager->retrieveIdentity([
            'uid' => 'netid',
            'cn' => 'Test User',
        ]);
        $this->assertEquals('Test User', $shib->name());

        $shib = $identityManager->retrieveIdentity([
            'uid' => 'netid',
            'givenName' => 'Test',
            'sn' => 'User',
        ]);
        $this->assertEquals('Test User', $shib->name());
    }

    public function testAuthorizeUser()
    {
        $identityManager = new ShibIdentityManager;
        $remoteIdentity = $identityManager->retrieveIdentity([
            'Shib_Identity_Provider' => 'https://shibidp-test.cit.cornell.edu/idp/shibboleth',
            'uid' => 'netid',
            'displayName' => 'Test User',
            'eduPersonPrincipalName' => 'netid@cornell.edu',
        ]);
        $event = new CUAuthenticated('netid@cornell.edu');
        $listener = new AuthorizeUser($identityManager);
        $listener->handle($event, $remoteIdentity);

        $this->assertTrue(auth()->check());
        $this->assertEquals('Test User', auth()->user()->name);
        $this->assertEquals('netid@cornell.edu', auth()->user()->email);
    }
}
