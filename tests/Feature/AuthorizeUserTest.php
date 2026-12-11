<?php

namespace CornellCustomDev\LaravelStarterKit\CUAuth\Tests\Feature;

use CornellCustomDev\LaravelStarterKit\CUAuth\DataObjects\RemoteIdentity;
use CornellCustomDev\LaravelStarterKit\CUAuth\Events\CUAuthenticated;
use CornellCustomDev\LaravelStarterKit\CUAuth\Listeners\AuthorizeUser;
use CornellCustomDev\LaravelStarterKit\CUAuth\Managers\ShibIdentityManager;
use Illuminate\Foundation\Auth\User;

class AuthorizeUserTest extends FeatureTestCase
{
    public function testDoesNotLogInWithoutPrimaryEmail()
    {
        $this->getTestUser(email: '')->save();
        $remoteIdentity = new RemoteIdentity(
            idp: 'https://shibidp-test.cit.cornell.edu/idp/shibboleth',
            uid: 'netid',
            displayName: 'Test User',
        );

        $listener = new AuthorizeUser(new ShibIdentityManager);
        $listener->handle(new CUAuthenticated('netid'), $remoteIdentity);

        $this->assertGuest();
        $this->assertSame(1, User::count());
    }
}
