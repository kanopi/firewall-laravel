<?php

declare(strict_types=1);

/*
 * This file is part of the kanopi/firewall-laravel package.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Kanopi\Firewall\Laravel\Tests\Feature;

use Illuminate\Http\Request;
use Kanopi\Firewall\Challenge\ChallengeProviderRegistry;
use Kanopi\Firewall\Challenge\TokenManager;
use Kanopi\Firewall\Exception\ChallengeRequiredException;
use Kanopi\Firewall\Exception\ChallengeSolvedException;
use Kanopi\Firewall\Exception\FirewallBlockedException;
use Kanopi\Firewall\Laravel\Http\FirewallResponder;
use Kanopi\Firewall\Laravel\Tests\TestCase;
use Kanopi\Firewall\Page\BlockPage;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/**
 * Turning the firewall's exceptions into responses.
 */
final class ResponderTest extends TestCase
{
    #[Test]
    public function it_renders_a_block_through_the_published_view(): void
    {
        $response = $this->responder()->block(
            Request::create('/'),
            new FirewallBlockedException('Access denied for 203.0.113.9', 403)
        );

        $this->assertSame(403, $response->getStatusCode());
        $this->assertStringContainsString('Request blocked', (string) $response->getContent());
        $this->assertStringContainsString('Access denied for 203.0.113.9', (string) $response->getContent());
    }

    /**
     * The banning message is escaped, because it can contain visitor input.
     *
     * The library interpolates template tokens into it — the client's own IP
     * and the URL they asked for — so a request for
     * `/<script>alert(1)</script>` reaches this view as text an attacker chose.
     */
    #[Test]
    public function the_banning_message_is_escaped(): void
    {
        $response = $this->responder()->block(
            Request::create('/'),
            new FirewallBlockedException('Blocked: <script>alert(1)</script>', 403)
        );

        $body = (string) $response->getContent();

        $this->assertStringNotContainsString('<script>alert(1)</script>', $body);
        $this->assertStringContainsString('&lt;script&gt;', $body);
    }

    /**
     * A request value in the banning message is escaped once, not twice (#14).
     *
     * The library HTML-escapes what it interpolates, and the view escaped it
     * again, so a path with an apostrophe showed as `&#039;`.
     */
    #[Test]
    public function an_interpolated_request_value_is_escaped_exactly_once(): void
    {
        config([
            'firewall.global.banning_message' => 'No entry to {{ request.path }}',
            'firewall.plugins' => [[
                'plugin' => \Kanopi\Firewall\Plugins\Url::class,
                'response' => 'block',
                'name' => 'apostrophe',
                'config' => ['path@starts_with:/o'],
            ]],
        ]);

        $html = (string) $this->get("/o'reilly&co")->assertStatus(400)->getContent();

        $this->assertStringContainsString('No entry to /o&#039;reilly&amp;co', $html);
        $this->assertStringNotContainsString('&amp;#039;', $html);

        $this->getJson("/o'reilly&co")
            ->assertStatus(400)
            ->assertExactJson(['message' => "No entry to /o'reilly&co"]);
    }

    /**
     * Library-escaped markup stays inert: decoded once, then escaped once by Blade.
     */
    #[Test]
    public function decoding_the_message_does_not_open_markup(): void
    {
        $response = $this->responder()->block(
            Request::create('/'),
            new FirewallBlockedException('Blocked: &lt;script&gt;alert(1)&lt;/script&gt;', 403)
        );

        $body = (string) $response->getContent();

        $this->assertStringNotContainsString('<script>alert(1)</script>', $body);
        $this->assertStringContainsString('&lt;script&gt;alert(1)&lt;/script&gt;', $body);
    }

    /**
     * `global.block_page` (2.37) is served as the page the library built (#48).
     *
     * It was escaped into `block.blade.php`, so the visitor saw the page's
     * HTML source.
     */
    #[Test]
    public function a_configured_block_page_is_served_as_it_is(): void
    {
        $this->blockWithAPage(['firewall.global.block_page' => ['heading' => 'Not this time']]);

        $response = $this->get('/blocked')->assertStatus(400);
        $body = (string) $response->getContent();

        $this->assertStringStartsWith('<!DOCTYPE html>', ltrim($body));
        $this->assertStringContainsString('Not this time', $body);
        $this->assertStringNotContainsString('&lt;!DOCTYPE', $body);
        $this->assertStringNotContainsString('&mdash; Request blocked', $body, 'The Blade view should not wrap the page.');
        $this->assertStringStartsWith('text/html', (string) $response->headers->get('Content-Type'));
        $this->assertSame(BlockPage::CONTENT_SECURITY_POLICY, $response->headers->get('Content-Security-Policy'));
        $this->assertSame('nosniff', $response->headers->get('X-Content-Type-Options'));
        $this->assertNotCacheable($response->baseResponse);
    }

    /**
     * A JSON client gets the page too, unless `banning_json` is on.
     *
     * The library chose the body, and it chose HTML: wrapping it in
     * `{"message": …}` would hand an API client a document in a string.
     */
    #[Test]
    public function a_block_page_is_not_wrapped_for_a_json_client(): void
    {
        $this->blockWithAPage(['firewall.global.block_page' => true]);

        $response = $this->getJson('/blocked')->assertStatus(400);

        $this->assertStringStartsWith('text/html', (string) $response->headers->get('Content-Type'));
        $this->assertStringNotContainsString('"message"', (string) $response->getContent());
    }

    /**
     * `global.banning_json` (2.37) is sent as the library wrote it, not encoded twice (#48).
     */
    #[Test]
    public function a_banning_json_body_is_not_encoded_twice(): void
    {
        $this->blockWithAPage(['firewall.global.banning_json' => true]);

        $response = $this->getJson('/blocked')->assertStatus(400);

        $this->assertStringStartsWith('application/json', (string) $response->headers->get('Content-Type'));
        $this->assertSame('nosniff', $response->headers->get('X-Content-Type-Options'));
        $this->assertNull($response->headers->get('Content-Security-Policy'));
        $this->assertNotCacheable($response->baseResponse);
        $response->assertJson(['error' => 'blocked', 'status' => 400]);
        $response->assertJsonMissingPath('message');
    }

    /**
     * A browser still gets the view when only `banning_json` is on.
     */
    #[Test]
    public function banning_json_leaves_a_browser_on_the_view(): void
    {
        $this->blockWithAPage(['firewall.global.banning_json' => true]);

        $this->get('/blocked')->assertStatus(400)->assertSee('&mdash; Request blocked', false);
    }

    /**
     * `global.lockdown_page` (2.37) is served as it is, and keeps its `Retry-After`.
     */
    #[Test]
    public function a_lockdown_page_is_served_as_it_is(): void
    {
        config([
            'firewall.global.mode' => 'lockdown',
            'firewall.global.lockdown_page' => ['heading' => 'Back soon'],
        ]);

        $response = $this->get('/blocked')->assertStatus(503);
        $body = (string) $response->getContent();

        $this->assertStringContainsString('Back soon', $body);
        $this->assertStringNotContainsString('&lt;', $body);
        $this->assertSame(BlockPage::CONTENT_SECURITY_POLICY, $response->headers->get('Content-Security-Policy'));
        $this->assertNotNull($response->headers->get('Retry-After'));
    }

    /**
     * The body is decided by the exception's content type, whoever raised it.
     */
    #[Test]
    public function the_exceptions_content_type_decides_the_body(): void
    {
        $html = '<!DOCTYPE html><html><body><h1>Refused</h1></body></html>';
        $page = $this->responder()->block(
            Request::create('/'),
            new FirewallBlockedException($html, 403, null, 'text/html; charset=utf-8')
        );

        $this->assertSame($html, $page->getContent());
        $this->assertSame('text/html; charset=utf-8', $page->headers->get('Content-Type'));

        $json = '{"error":"blocked","status":429,"request_id":""}';
        $body = $this->responder()->block(
            Request::create('/'),
            new FirewallBlockedException($json, 429, null, 'application/json; charset=utf-8')
        );

        $this->assertSame(429, $body->getStatusCode());
        $this->assertSame($json, $body->getContent());

        $text = $this->responder()->block(
            Request::create('/'),
            new FirewallBlockedException('<b>plain</b>', 403)
        );

        $this->assertStringContainsString('&lt;b&gt;plain&lt;/b&gt;', (string) $text->getContent());
    }

    /**
     * Notices arrive as a list from the library, and as a string where its declared type allows one.
     */
    #[Test]
    public function json_challenge_notices_accept_a_list_or_a_string(): void
    {
        $request = Request::create('/gated', 'GET', server: ['HTTP_ACCEPT' => 'application/json']);
        foreach ([
            'list' => [['First.', 'Second.'], ['First.', 'Second.']],
            'string' => ['Only one.', ['Only one.']],
            'empty string' => ['', []],
            'absent' => [null, []],
        ] as $case => [$given, $expected]) {
            $context = $given === null ? [] : ['notices' => $given];
            $body = json_decode((string) $this->responder()->challenge(
                $request,
                new ChallengeRequiredException('Challenge required', null, null, '', $context)
            )->getContent(), true);

            $this->assertIsArray($body, $case);
            $this->assertSame($expected, $body['challenge']['notices'], $case);
        }
    }

    /**
     * A JSON client is told the URL the interstitial itself would post to (#14).
     *
     * That honours `challenge.submit_url` and a subdirectory base path, where
     * the configured path alone would 404.
     */
    #[Test]
    public function a_json_challenge_names_the_firewalls_own_submit_url(): void
    {
        $this->configureChallenge();

        $exception = $this->challengeException();
        $request = Request::create('/gated', 'GET', server: ['HTTP_ACCEPT' => 'application/json']);

        $body = json_decode((string) $this->responder()->challenge($request, $exception)->getContent(), true);

        $this->assertIsArray($body);
        $this->assertSame('/_firewall/challenge', $body['challenge']['path']);

        $subdirectory = new ChallengeRequiredException(
            'Challenge required',
            null,
            null,
            '',
            ['submit_url' => '/shop/_firewall/challenge']
        );

        $body = json_decode((string) $this->responder()->challenge($request, $subdirectory)->getContent(), true);

        $this->assertIsArray($body);
        $this->assertSame('/shop/_firewall/challenge', $body['challenge']['path']);
    }

    /**
     * A missing view must not turn a block into a 500.
     *
     * A 500 is both the wrong status — the request was refused, not broken —
     * and a page that leaks a stack trace while `APP_DEBUG` is on.
     */
    #[Test]
    public function a_missing_block_view_falls_back_to_plain_text(): void
    {
        config(['firewall.views.block' => 'no-such-view']);

        $response = $this->responder()->block(
            Request::create('/'),
            new FirewallBlockedException('Refused', 403)
        );

        $this->assertSame(403, $response->getStatusCode());
        $this->assertSame('Refused', $response->getContent());
        $this->assertStringStartsWith('text/plain', (string) $response->headers->get('Content-Type'));
    }

    /**
     * A missing challenge view still serves a challenge the visitor can solve (#6).
     *
     * It used to fall back to the exception's message — which the challenge
     * path never sets — so every challenged visitor got a blank page with
     * nothing to submit, a lockout caused by a typo in `firewall.views`.
     */
    #[Test]
    public function a_missing_challenge_view_still_serves_the_interstitial(): void
    {
        config(['firewall.views.challenge' => 'no-such-view']);
        $this->configureChallenge();

        $response = $this->responder()->challenge(
            Request::create('/gated'),
            $this->challengeException()
        );

        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringStartsWith('text/html', (string) $response->headers->get('Content-Type'));
        $this->assertStringContainsString('challenge_answer', (string) $response->getContent());
        $this->assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
    }

    /**
     * With neither a view nor an interstitial, the fallback is still an empty page, not a 500.
     */
    #[Test]
    public function a_missing_challenge_view_with_nothing_to_render_is_empty(): void
    {
        config(['firewall.views.challenge' => 'no-such-view']);

        $response = $this->responder()->challenge(
            Request::create('/gated'),
            new ChallengeRequiredException('Challenge required')
        );

        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame('', $response->getContent());
    }

    #[Test]
    public function it_renders_the_interstitial_from_the_configured_provider(): void
    {
        $this->configureChallenge();

        $response = $this->responder()->challenge(
            Request::create('/gated'),
            $this->challengeException()
        );

        $body = (string) $response->getContent();

        $this->assertStringContainsString('action="/_firewall/challenge"', $body);
        $this->assertStringContainsString('value="/gated"', $body);
        // The signed provider token the firewall chose, carried through rather
        // than reassembled — the whole point of the 2.26 exception change.
        $this->assertStringContainsString('math.signed-by-the-firewall', $body);
    }

    /**
     * A challenge with no usable secret renders an empty body, not a 500.
     *
     * `Firewall::create()` refuses to start in that state, so reaching here
     * means the configuration changed under a running worker. An empty page is
     * a poor answer and a truthful one; throwing would turn a challenge into a
     * server error.
     */
    /**
     * An exception carrying no provider renders an empty body, not a 500.
     *
     * The library raises one in that shape only when it could not resolve a
     * provider — a state `Firewall::create()` refuses to start in, so reaching
     * it means the configuration changed under a running worker.
     * `renderInterstitial()` throws a ConfigurationException; swallowing it is
     * deliberate. An empty page is a poor answer and a truthful one, and
     * turning a challenge into a server error is worse.
     */
    #[Test]
    public function a_challenge_carrying_no_provider_renders_an_empty_body(): void
    {
        $response = $this->responder()->challenge(
            Request::create('/gated'),
            new ChallengeRequiredException('Challenge required')
        );

        $this->assertSame(200, $response->getStatusCode());
        $this->assertSame('', trim((string) $response->getContent()));
    }

    /**
     * A rule's own provider is honoured, not the configured default.
     *
     * This is what 2.26 fixed and what this package could not do before it. The
     * exception now names the provider the matched rule asked for, so a rule
     * using `metadata.challenge_provider` gets *its* interstitial — where
     * previously every challenge rendered `challenge.provider` regardless, and
     * the pass token a visitor earned did not open the rule that stopped them.
     */
    #[Test]
    public function a_per_rule_provider_is_rendered_rather_than_the_default(): void
    {
        config([
            'firewall.challenge.secret' => 'long-enough-secret-for-hmac-signing-here',
            // The default is deliberately something else, so rendering the
            // default would be visible rather than coincidentally identical.
            'firewall.challenge.provider' => 'altcha',
        ]);

        $response = $this->responder()->challenge(
            Request::create('/gated'),
            $this->challengeException('math')
        );

        $body = (string) $response->getContent();

        // The math provider asks an arithmetic question; altcha does not.
        $this->assertStringContainsString('challenge_answer', $body);
        $this->assertStringContainsString('math.signed-by-the-firewall', $body);
    }

    #[Test]
    public function it_redirects_a_solved_challenge_and_sets_the_pass_cookie(): void
    {
        $response = $this->responder()->solved(
            Request::create('/_firewall/challenge', 'POST', ['ttl' => '600']),
            new ChallengeSolvedException('the-token', '/gated')
        );

        $this->assertSame(303, $response->getStatusCode());
        $this->assertSame('/gated', $response->headers->get('Location'));

        $cookie = $response->headers->getCookies()[0];
        $this->assertSame('fw_challenge_pass', $cookie->getName());
        $this->assertSame('the-token', $cookie->getValue());
    }

    /**
     * The cookie lifetime comes from the token's signed expiry.
     *
     * It has to match the token's own expiry: a cookie that outlived it would
     * leave a visitor holding a pass that is silently refused, and one that
     * expired first would re-challenge somebody whose token was still good.
     *
     * The posted `ttl` here is hostile on purpose. It is the visitor's own
     * proposal, which the library stopped believing in 2.32, and it must not
     * decide the cookie either.
     */
    #[Test]
    public function the_pass_cookie_expiry_follows_the_tokens_signed_expiry(): void
    {
        $this->configureChallenge();

        $response = $this->responder()->solved(
            Request::create('/_firewall/challenge', 'POST', ['ttl' => '999999999']),
            new ChallengeSolvedException($this->passToken(600), '/gated')
        );

        $expires = $response->headers->getCookies()[0]->getExpiresTime();

        $this->assertGreaterThan(time() + 500, $expires);
        $this->assertLessThanOrEqual(time() + 600, $expires);
    }

    /**
     * A token whose claims cannot be read falls back to an hour.
     *
     * Only reachable when the configuration changed under a running worker,
     * since `evaluate()` minted the token with the configured secret moments
     * earlier. An hour is the library's default `challenge.ttl` and its
     * ceiling on any pass, so the cookie cannot outlive a token by more.
     *
     * @param array<string, mixed> $challenge
     */
    #[Test]
    #[DataProvider('unreadableTokens')]
    public function an_unreadable_token_falls_back_to_an_hour(array $challenge, bool $signed): void
    {
        config($challenge);

        $response = $this->responder()->solved(
            Request::create('/_firewall/challenge', 'POST', ['ttl' => '999999999']),
            new ChallengeSolvedException($signed ? $this->passToken(600) : 'not-a-token', '/gated')
        );

        $expires = $response->headers->getCookies()[0]->getExpiresTime();

        $this->assertGreaterThan(time() + 3500, $expires);
        $this->assertLessThanOrEqual(time() + 3600, $expires);
    }

    /**
     * @return array<string, array{0: array<string, mixed>, 1: bool}>
     */
    public static function unreadableTokens(): array
    {
        return [
            'not a token' => [['firewall.challenge.secret' => 'long-enough-secret-for-hmac-signing-here'], false],
            'signed with another secret' => [['firewall.challenge.secret' => 'a-different-secret-rotated-under-the-worker'], true],
            'no secret configured' => [['firewall.challenge.secret' => ''], true],
        ];
    }

    #[Test]
    public function the_pass_cookie_can_be_switched_off(): void
    {
        config(['firewall.challenge.cookie_name' => '']);

        $response = $this->responder()->solved(
            Request::create('/_firewall/challenge', 'POST'),
            new ChallengeSolvedException('the-token', '/gated')
        );

        $this->assertSame([], $response->headers->getCookies());
    }

    /**
     * A responder built by hand, without the cookie-name resolver, still sets a cookie.
     *
     * The resolver argument was added in 1.4.0 and is optional: without it
     * the name is this package's config value, or the library's default.
     */
    #[Test]
    public function a_responder_built_without_the_name_resolver_reads_config(): void
    {
        $responder = fn (): FirewallResponder => new FirewallResponder(
            \Kanopi\Firewall\Laravel\Support\Settings::for($this->app),
            $this->app->make('view'),
            fn (): \Kanopi\Firewall\Utility\ChallengePasses => $this->app->make(\Kanopi\Firewall\Utility\ChallengePasses::class)
        );
        $solve = static fn (FirewallResponder $responder): array => $responder->solved(
            Request::create('/_firewall/challenge', 'POST'),
            new ChallengeSolvedException('the-token', '/gated')
        )->headers->getCookies();

        config(['firewall.challenge.cookie_name' => null]);
        $this->assertSame('fw_challenge_pass', $solve($responder())[0]->getName());

        config(['firewall.challenge.cookie_name' => 'STYXKEY_own']);
        $this->assertSame('STYXKEY_own', $solve($responder())[0]->getName());
    }

    #[Test]
    public function a_solving_api_client_gets_json_rather_than_a_redirect(): void
    {
        $request = Request::create('/_firewall/challenge', 'POST');
        $request->headers->set('Accept', 'application/json');

        $response = $this->responder()->solved($request, new ChallengeSolvedException('t', '/gated'));

        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringContainsString('"token":"t"', (string) $response->getContent());

        // The cookie is set for a JSON client too: an SPA using the header
        // delivery path still benefits from it on any full page load.
        $this->assertNotSame([], $response->headers->getCookies());
    }

    #[Test]
    public function a_custom_view_name_is_honoured(): void
    {
        $this->app->make('view')->addNamespace('fixtures', __DIR__ . '/../Fixtures/views');
        config(['firewall.views.block' => 'fixtures::custom-block']);

        $response = $this->responder()->block(
            Request::create('/'),
            new FirewallBlockedException('Refused', 403)
        );

        $this->assertStringContainsString('A HOST OVERRODE THIS', (string) $response->getContent());
        $this->assertStringContainsString('Refused', (string) $response->getContent());
    }

    /**
     * A challenge exception shaped the way the firewall raises one.
     *
     * Since 2.26 the exception carries the provider and the render context, and
     * `renderInterstitial()` uses them — so an exception built with only a
     * message renders nothing at all. Constructing a realistic one here is not
     * ceremony: it is the difference between exercising the render path and
     * asserting that an empty string is empty.
     */
    private function challengeException(string $providerName = 'math'): ChallengeRequiredException
    {
        $secret = 'long-enough-secret-for-hmac-signing-here';
        $tokens = new TokenManager($secret, $providerName, $providerName);
        $registry = new ChallengeProviderRegistry($tokens, $providerName, []);
        $provider = $registry->get($providerName);

        return new ChallengeRequiredException(
            'Challenge required by plugin: gate',
            null,
            $provider,
            $providerName,
            [
                'submit_url' => '/_firewall/challenge',
                'redirect_to' => '/gated',
                'ttl' => '3600',
                'cookie_name' => 'fw_challenge_pass',
                'header_name' => 'X-Firewall-Challenge',
                'provider_token' => 'math.signed-by-the-firewall',
            ]
        );
    }

    /**
     * A pass token minted the way `evaluate()` mints one.
     */
    private function passToken(int $ttl): string
    {
        return (new TokenManager('long-enough-secret-for-hmac-signing-here', 'math', 'math'))
            ->mint(Request::create('/gated'), $ttl, 'math');
    }

    /**
     * One rule refusing /blocked, plus the given settings.
     *
     * @param array<string, mixed> $settings
     */
    private function blockWithAPage(array $settings): void
    {
        config($settings + [
            'firewall.plugins' => [[
                'plugin' => \Kanopi\Firewall\Plugins\Url::class,
                'response' => 'block',
                'name' => 'page',
                'config' => ['path:/blocked'],
            ]],
        ]);
    }

    private function configureChallenge(): void
    {
        config(['firewall.challenge.secret' => 'long-enough-secret-for-hmac-signing-here']);
    }

    private function responder(): FirewallResponder
    {
        return $this->app->make(FirewallResponder::class);
    }
}
