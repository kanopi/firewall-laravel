<?php

declare(strict_types=1);

/*
 * This file is part of the kanopi/firewall-laravel package.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Kanopi\Firewall\Laravel\Tests\Feature;

use Illuminate\Contracts\Encryption\Encrypter;
use Illuminate\Cookie\Middleware\EncryptCookies;
use Illuminate\Http\Request;
use Kanopi\Firewall\Exception\ChallengeSolvedException;
use Kanopi\Firewall\Laravel\FirewallFactory;
use Kanopi\Firewall\Laravel\Http\FirewallResponder;
use Kanopi\Firewall\Laravel\Tests\TestCase;
use Orchestra\Testbench\Attributes\DefineEnvironment;
use PHPUnit\Framework\Attributes\Test;

/**
 * Challenge settings a preset can choose (#49).
 *
 * `challenge.provider` and `challenge.cookie_name` used to be sent from
 * `config/firewall.php` on every request, as `math` and `fw_challenge_pass`,
 * and that array is merged last. So the `challenge-pantheon` preset (2.39),
 * which exists to set a `STYXKEY_` cookie and the `altcha` provider, changed
 * neither — and the responder and the `EncryptCookies` exclusion read the
 * cookie name from Laravel's config alone, so they would have disagreed with
 * the firewall even if it had.
 */
final class ChallengeSettingsTest extends TestCase
{
    private const SECRET = 'test-secret-that-is-long-enough-to-be-a-real-hmac-key';

    private const PANTHEON_COOKIE = 'STYXKEY_fw_challenge_pass';

    protected function defineRoutes($router): void
    {
        $router->get('/gated', static fn (): string => 'through');
    }

    protected function setUp(): void
    {
        parent::setUp();

        config([
            'firewall.challenge.secret' => self::SECRET,
            'firewall.plugins' => [[
                'plugin' => \Kanopi\Firewall\Plugins\Url::class,
                'response' => 'challenge',
                'name' => 'gate-the-page',
                'config' => ['path:/gated'],
            ]],
        ]);
    }

    /**
     * Unset, both are left out of the config this package sends.
     */
    #[Test]
    public function unset_provider_and_cookie_name_are_not_sent(): void
    {
        $inline = $this->factory()->translator()->inlineConfig();

        $this->assertArrayNotHasKey('provider', $inline['challenge']);
        $this->assertArrayNotHasKey('cookie_name', $inline['challenge']);
    }

    /**
     * With nothing choosing them, the library's defaults apply, as before.
     */
    #[Test]
    public function the_library_defaults_apply_when_nothing_sets_them(): void
    {
        $this->assertSame('fw_challenge_pass', $this->factory()->passCookieName());
        $this->assertTrue($this->encryptCookies()->isDisabled('fw_challenge_pass'));
        $this->assertStringContainsString('challenge_answer', (string) $this->get('/gated')->getContent());
        $this->assertSame('fw_challenge_pass', $this->solvedCookieName());
    }

    /**
     * The preset's cookie is the one set, and the one `EncryptCookies` leaves alone.
     */
    #[Test]
    #[DefineEnvironment('withPantheonPreset')]
    public function the_challenge_pantheon_preset_sets_the_cookie(): void
    {
        $this->assertSame(self::PANTHEON_COOKIE, $this->factory()->passCookieName());
        $this->assertSame(self::PANTHEON_COOKIE, $this->solvedCookieName());
        $this->assertTrue($this->encryptCookies()->isDisabled(self::PANTHEON_COOKIE));
    }

    /**
     * The preset's provider is the one served.
     */
    #[Test]
    #[DefineEnvironment('withPantheonPreset')]
    public function the_challenge_pantheon_preset_sets_the_provider(): void
    {
        $body = (string) $this->get('/gated')->assertOk()->getContent();

        $this->assertStringContainsString('altcha', $body);
        $this->assertStringNotContainsString('challenge_answer', $body);
    }

    /**
     * A value set in `config/firewall.php` (or its env var) still wins over the preset.
     */
    #[Test]
    #[DefineEnvironment('withPantheonPresetAndOwnSettings')]
    public function a_configured_value_wins_over_the_preset(): void
    {
        $this->assertSame('custom_pass', $this->factory()->passCookieName());
        $this->assertSame('custom_pass', $this->solvedCookieName());
        $this->assertTrue($this->encryptCookies()->isDisabled('custom_pass'));
        $this->assertStringContainsString('challenge_answer', (string) $this->get('/gated')->getContent());
    }

    /**
     * An empty name still switches the cookie off.
     */
    #[Test]
    #[DefineEnvironment('withPantheonPreset')]
    public function an_empty_configured_name_still_switches_the_cookie_off(): void
    {
        config(['firewall.challenge.cookie_name' => '']);

        $this->assertSame('', $this->factory()->passCookieName());
        $this->assertNull($this->solvedCookieName());
    }

    /**
     * A configuration that cannot load is not an exception out of `boot()`.
     *
     * Building the firewall reports it, under `on_boot_failure`. Here the
     * library's default name is the best answer there is.
     */
    #[Test]
    public function an_unloadable_configuration_falls_back_to_the_default_name(): void
    {
        config(['firewall.presets' => ['no-such-preset']]);

        $this->assertSame('fw_challenge_pass', $this->factory()->passCookieName());
    }

    /**
     * The shipped config file maps the env vars, and leaves both NULL without them.
     */
    #[Test]
    public function the_env_vars_still_set_both(): void
    {
        $this->assertNull($this->shippedChallenge()['provider']);
        $this->assertNull($this->shippedChallenge()['cookie_name']);

        putenv('FIREWALL_CHALLENGE_PROVIDER=altcha');
        putenv('FIREWALL_CHALLENGE_COOKIE=' . self::PANTHEON_COOKIE);

        try {
            $challenge = $this->shippedChallenge();
        } finally {
            putenv('FIREWALL_CHALLENGE_PROVIDER');
            putenv('FIREWALL_CHALLENGE_COOKIE');
        }

        $this->assertSame('altcha', $challenge['provider']);
        $this->assertSame(self::PANTHEON_COOKIE, $challenge['cookie_name']);
    }

    /**
     * `FIREWALL_CHALLENGE_COOKIE_PATH` sets `challenge.cookie_path` (kanopi/firewall 2.40).
     *
     * Unset or empty, it is NULL and left out of the config this package
     * sends, so the library's `/` applies: an empty string would be a path the
     * firewall refuses to start with.
     */
    #[Test]
    public function the_env_var_sets_the_cookie_path(): void
    {
        $this->assertNull($this->shippedChallenge()['cookie_path']);

        putenv('FIREWALL_CHALLENGE_COOKIE_PATH=');

        try {
            $empty = $this->shippedChallenge()['cookie_path'];
            putenv('FIREWALL_CHALLENGE_COOKIE_PATH=/search');
            $set = $this->shippedChallenge()['cookie_path'];
        } finally {
            putenv('FIREWALL_CHALLENGE_COOKIE_PATH');
        }

        $this->assertNull($empty);
        $this->assertSame('/search', $set);

        config(['firewall.challenge.cookie_path' => null]);
        $this->assertArrayNotHasKey('cookie_path', $this->factory()->translator()->inlineConfig()['challenge']);

        config(['firewall.challenge.cookie_path' => '/search']);
        $this->assertSame('/search', $this->factory()->translator()->inlineConfig()['challenge']['cookie_path']);
    }

    /**
     * @param \Illuminate\Foundation\Application $app
     */
    protected function withPantheonPreset($app): void
    {
        $app['config']->set('firewall.presets', ['challenge-pantheon']);
        $app['config']->set('firewall.challenge.provider', null);
        $app['config']->set('firewall.challenge.cookie_name', null);
    }

    /**
     * @param \Illuminate\Foundation\Application $app
     */
    protected function withPantheonPresetAndOwnSettings($app): void
    {
        $app['config']->set('firewall.presets', ['challenge-pantheon']);
        $app['config']->set('firewall.challenge.provider', 'math');
        $app['config']->set('firewall.challenge.cookie_name', 'custom_pass');
    }

    /**
     * The name of the cookie a solved challenge sets, or NULL when it sets none.
     */
    private function solvedCookieName(): ?string
    {
        $response = $this->app->make(FirewallResponder::class)->solved(
            Request::create('/_firewall/challenge', 'POST'),
            new ChallengeSolvedException('the-token', '/gated')
        );

        $cookies = $response->headers->getCookies();

        return $cookies === [] ? null : $cookies[0]->getName();
    }

    /**
     * The `challenge` section of the shipped config file, evaluated now.
     *
     * @return array<string, mixed>
     */
    private function shippedChallenge(): array
    {
        /** @var array{challenge: array<string, mixed>} $config */
        $config = require __DIR__ . '/../../config/firewall.php';

        return $config['challenge'];
    }

    private function encryptCookies(): EncryptCookies
    {
        return new EncryptCookies($this->app->make(Encrypter::class));
    }

    private function factory(): FirewallFactory
    {
        return $this->app->make(FirewallFactory::class);
    }
}
