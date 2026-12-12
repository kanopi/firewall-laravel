<?php

declare(strict_types=1);

/*
 * This file is part of the kanopi/firewall-laravel package.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Kanopi\Firewall\Laravel\Http;

use Illuminate\Contracts\View\Factory as ViewFactory;
use Illuminate\Http\Request;
use Kanopi\Firewall\Exception\ChallengeRequiredException;
use Kanopi\Firewall\Exception\ChallengeSolvedException;
use Kanopi\Firewall\Exception\FirewallBlockedException;
use Kanopi\Firewall\Exception\FirewallException;
use Kanopi\Firewall\Exception\FirewallLockdownException;
use Kanopi\Firewall\Exception\FirewallRedirectException;
use Kanopi\Firewall\Laravel\Support\Settings;
use Kanopi\Firewall\Page\BlockPage;
use Kanopi\Firewall\Utility\NoStore;
use Kanopi\Firewall\Utility\ChallengePasses;
use Symfony\Component\HttpFoundation\Cookie;
use Symfony\Component\HttpFoundation\Response;

/**
 * Turn the firewall's request-time exceptions into Laravel responses.
 *
 * Block (and lockdown, which extends it), redirect, challenge required and
 * challenge solved.
 *
 * These exist only in `exception` mode, which is the mode this integration
 * always runs the library in when enforcement is wanted. In its default `block`
 * mode the library writes the response itself and calls `exit()`; everything
 * here is the Laravel-rendered equivalent of what it would have written.
 */
final class FirewallResponder
{
    /**
     * Cookie lifetime used when the token's own expiry cannot be read.
     *
     * The library's default `challenge.ttl`, which since 2.30 is also the
     * ceiling on any pass. Reaching it means the token did not verify against
     * the configured secret — which `evaluate()` minted it with moments ago,
     * so only a configuration changed under a running worker gets here.
     */
    private const DEFAULT_TTL = 3600;

    /**
     * @param \Closure(): ChallengePasses $passes
     *   Resolves the library's pass reader against the current configuration.
     *   A closure rather than an instance because this responder is a
     *   singleton and the configuration it reads is not: resolving per solve
     *   keeps it reading the same config the firewall that minted the token
     *   did.
     * @param (\Closure(): string)|null $passCookieName
     *   Resolves the pass cookie's effective name, for the same reason. It can
     *   come from a preset rather than this package's config (#49), so the
     *   service provider reads it from the merged configuration, and only
     *   when a challenge is solved. Optional so that a responder built by
     *   hand keeps working: without it the name is this package's config
     *   value, or the library's default.
     */
    public function __construct(
        private readonly Settings $settings,
        private readonly ViewFactory $views,
        private readonly \Closure $passes,
        private readonly ?\Closure $passCookieName = null
    ) {
    }

    /**
     * Render a block.
     *
     * The status code is the plugin's, not a fixed 403: rules can specify
     * their own, and a config that says 429 for a rate limit and 403 for an IP
     * ban means it.
     *
     * The message is the library's interpolated banning message. It is passed
     * to the view as data and escaped there — it can contain the client's own
     * IP address and the requested URL through the library's template tokens,
     * which makes it attacker-influenced text.
     *
     * Unless the library already wrote the whole body. Since 2.37 the message
     * can be a complete HTML document (`global.block_page`,
     * `global.lockdown_page`, a rule's `metadata.block_page`) or a JSON body
     * (`global.banning_json`), and `getContentType()` says which. Those are
     * sent as they are: see `finishedBody()`.
     */
    public function block(Request $request, FirewallBlockedException $exception): Response
    {
        $status = $exception->getStatusCode();
        $headers = $this->retryAfterHeaders($exception);

        $finished = $this->finishedBody($exception, $status, $headers);

        if ($finished instanceof Response) {
            return $finished;
        }

        if ($this->wantsJson($request)) {
            return new \Illuminate\Http\JsonResponse([
                'message' => $this->plainMessage($exception),
            ], $status, $headers + $this->noStoreHeaders());
        }

        return $this->render(
            $this->viewName('block'),
            [
                'message' => $this->plainMessage($exception),
                'status' => $status,
                'request' => $request,
                // The view can say "try again in a few minutes" rather than
                // "you are blocked", which is the difference between a lockdown
                // and a ban for the customer reading it.
                'retry_after' => $exception instanceof FirewallLockdownException
                    ? $exception->getRetryAfter()
                    : null,
            ],
            $status,
            $headers + $this->noStoreHeaders()
        );
    }

    /**
     * The library's own block page or JSON body, sent as it is (2.37).
     *
     * The library builds these itself and escapes every placeholder it
     * substitutes, so the body is finished: escaping it into `block.blade.php`
     * showed the visitor the page's HTML source, and wrapping it in this
     * package's `{"message": …}` encoded the JSON a second time (#48). The
     * headers are the ones the library sends with each in `block` mode: the
     * page's `Content-Security-Policy`, which refuses script outright, and
     * `nosniff` on both.
     *
     * NULL for the plain-text message, which still goes through the view.
     *
     * @param array<string, string> $headers
     */
    private function finishedBody(FirewallBlockedException $exception, int $status, array $headers): ?Response
    {
        $contentType = $exception->getContentType();
        $mediaType = strtolower(trim(explode(';', $contentType, 2)[0]));

        $headers = ['Content-Type' => $contentType, 'X-Content-Type-Options' => 'nosniff']
            + $headers
            + $this->noStoreHeaders();

        return match ($mediaType) {
            'text/html' => new Response(
                $exception->getMessage(),
                $status,
                ['Content-Security-Policy' => BlockPage::CONTENT_SECURITY_POLICY] + $headers
            ),
            'application/json' => new Response($exception->getMessage(), $status, $headers),
            default => null,
        };
    }

    /**
     * Send the visitor somewhere instead of refusing them.
     *
     * `response: redirect`, added in 2.26 — the gentler end of a terminal
     * decision: a status page, a notice, a contact form for somebody who
     * believes they were caught wrongly. A block tells a visitor nothing and
     * leaves them nowhere to go, which is right for a scanner and poor for a
     * false positive.
     *
     * The location is taken from the exception without further sanitising, and
     * that is deliberate rather than an omission. It comes from the rule's
     * `metadata.redirect_to` — operator-authored configuration — and the
     * library never builds it from the request, so it cannot become an open
     * redirect. Re-sanitising it here would be a second implementation of a
     * rule that has to agree with the first, and this one would be wrong: an
     * operator redirecting to another host is doing something legitimate that
     * the challenge flow's same-origin rule would refuse.
     */
    public function redirect(FirewallRedirectException $exception): Response
    {
        return new \Illuminate\Http\RedirectResponse(
            $exception->getLocation(),
            $exception->getStatusCode(),
            // A redirect a rule chose is about this visitor right now, so a
            // shared cache must not serve it to the next one.
            $this->noStoreHeaders()
        );
    }

    /**
     * `Retry-After`, when the refusal is a lockdown rather than a ban.
     *
     * Only lockdown carries one: it is temporary by design, and saying when to
     * come back is the whole difference from a block. A ban has no honest
     * answer to that question.
     *
     * @return array<string, string>
     */
    private function retryAfterHeaders(FirewallBlockedException $exception): array
    {
        if (!$exception instanceof FirewallLockdownException) {
            return [];
        }

        $retryAfter = $exception->getRetryAfter();

        return $retryAfter > 0 ? ['Retry-After' => (string) $retryAfter] : [];
    }

    /**
     * Render the challenge interstitial.
     *
     * Served with 200, matching what the library writes in `block` mode. A 4xx
     * would be more descriptive of "you may not have this yet", and it loses
     * because the interstitial is a working page that the visitor is meant to
     * interact with: search engines, caches and error-tracking middleware all
     * treat a 4xx body as a failure to be discarded or reported, and any of
     * them doing so breaks the round-trip.
     *
     * The no-cache headers matter more than the status (see
     * `noStoreHeaders()`). The interstitial carries per-visitor signed state;
     * a shared cache holding one would serve the same challenge — and in a
     * stateless provider, the same answer — to everyone behind it.
     */
    public function challenge(Request $request, ChallengeRequiredException $exception): Response
    {
        if ($this->wantsJson($request)) {
            // No interstitial for an API client: it has no browser to solve it
            // in. 403 with a machine-readable body says "you are being
            // challenged and this channel cannot carry one", which a client
             // can act on. Rendering the HTML into a JSON client's response
            // would just be an unreadable body behind a 200.
            return new \Illuminate\Http\JsonResponse([
                'message' => $exception->getMessage(),
                'challenge' => [
                    'path' => $this->submitUrl($exception),
                    'notices' => $this->notices($exception),
                    'header' => $this->settings->text('firewall.challenge.header_name'),
                ],
            ], Response::HTTP_FORBIDDEN, $this->noStoreHeaders());
        }

        $body = $this->interstitial($request, $exception);

        return $this->render(
            $this->viewName('challenge'),
            ['body' => $body, 'request' => $request],
            Response::HTTP_OK,
            $this->noStoreHeaders()
        );
    }

    /**
     * Issue the pass token and send the visitor where they were going.
     *
     * `getRedirect()` is already sanitized by the library to a same-origin,
     * non-protocol-relative path, so it is safe to redirect to without further
     * checking — and re-sanitizing it here would be a second implementation of
     * a rule that has to agree with the first.
     */
    public function solved(Request $request, ChallengeSolvedException $exception): Response
    {
        $ttl = $this->passLifetime($exception->getToken());

        if ($this->wantsJson($request)) {
            $response = new \Illuminate\Http\JsonResponse([
                'token' => $exception->getToken(),
                'redirect' => $exception->getRedirect(),
            ], Response::HTTP_OK, $this->noStoreHeaders());
        } else {
            $response = new \Illuminate\Http\RedirectResponse(
                $exception->getRedirect(),
                Response::HTTP_SEE_OTHER,
                $this->noStoreHeaders()
            );
        }

        $cookieName = $this->passCookieName();

        if ($cookieName !== '') {
            // Attributes mirror what the library sets in `block` mode:
            // HttpOnly so script cannot read the pass, Secure so it is never
            // sent in clear, SameSite=Strict so a cross-site request cannot
            // spend it. Not set through Laravel's cookie jar, which would
            // encrypt the value via EncryptCookies — the firewall verifies
            // this cookie's HMAC itself, before Laravel's middleware has a
            // chance to decrypt it, so an encrypted value would never verify.
            //
            // The path is the library's (2.40): `challenge.cookie_path`, or
            // `/` when the page being returned to is outside it. Hard-coding
            // `/` sent the pass with every page, which on a CDN keyed on the
            // cookie (Pantheon's `STYXKEY_`) missed the cache on all of them.
            $response->headers->setCookie(Cookie::create($cookieName)
                ->withValue($exception->getToken())
                ->withExpires(time() + $ttl)
                ->withPath($exception->getCookiePath())
                ->withSecure(true)
                ->withHttpOnly(true)
                ->withSameSite(Cookie::SAMESITE_STRICT));
        }

        return $response;
    }

    /**
     * The name of the cookie that carries the pass, or '' for none.
     */
    private function passCookieName(): string
    {
        if ($this->passCookieName instanceof \Closure) {
            return ($this->passCookieName)();
        }

        $configured = $this->settings->section('firewall.challenge')['cookie_name'] ?? null;

        return is_string($configured) ? $configured : 'fw_challenge_pass';
    }

    /**
     * The banning message as plain text.
     *
     * The library HTML-escapes every request value it interpolates into the
     * message (`{path}`, `{ip}` and the rest), because in `block` mode it
     * writes the message straight into its own page. Here it is escaped again
     * by Blade, so a path with an apostrophe rendered as `&#039;` and the JSON
     * `message` carried entities too (#14). Decoded once, it is plain text:
     * Blade escapes it exactly once, and JSON and text clients get it as
     * written.
     */
    private function plainMessage(FirewallException $exception): string
    {
        return html_entity_decode($exception->getMessage(), ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }

    /**
     * Notices for the visitor: `challenge.notice` and any a listener added (2.35).
     *
     * The HTML interstitial renders them itself. An API client gets no page,
     * so without this it would lose exactly the line meant to explain why it
     * keeps being challenged.
     *
     * @return array<int, string>
     */
    private function notices(ChallengeRequiredException $exception): array
    {
        $notices = $this->contextValue($exception, 'notices');

        if (is_string($notices)) {
            return $notices === '' ? [] : [$notices];
        }

        return is_array($notices) ? array_values(array_filter($notices, is_string(...))) : [];
    }

    /**
     * One value from the exception's render context.
     *
     * The library declares the context `array<string, mixed>` (2.36.1), and
     * its values differ in shape: `notices` is a list of strings and `page` a
     * map. Returned as `mixed`, so each caller narrows the one it reads.
     */
    private function contextValue(ChallengeRequiredException $exception, string $key): mixed
    {
        return $exception->getRenderContext()[$key] ?? null;
    }

    /**
     * Where a client should POST its solution, as the firewall itself computes it.
     *
     * Read from the exception's render context — the same value the
     * interstitial's form posts to — so it honours `challenge.submit_url` and
     * a site served from a subdirectory (2.29). The configured `path` alone
     * would 404 there (#14). The path is the fallback for an exception raised
     * without a context.
     */
    private function submitUrl(ChallengeRequiredException $exception): string
    {
        $submitUrl = $exception->getRenderContext()['submit_url'] ?? null;

        return is_string($submitUrl) && $submitUrl !== ''
            ? $submitUrl
            : $this->settings->text('firewall.challenge.path', '/_firewall/challenge');
    }

    /**
     * Render the interstitial body.
     *
     * One call, because since 2.26 the exception carries everything needed:
     * the provider that was actually chosen for the matched rule, and the
     * render context the firewall would have used — including the signed
     * `provider_token` that tells a submission which provider it answers.
     *
     * ## What this replaced, and why it was wrong
     *
     * Before 2.26 `ChallengeRequiredException` carried only a message, so this
     * package rebuilt a provider from `challenge.provider` and rendered with a
     * context it assembled itself. That worked for the common case and was
     * quietly wrong for the one the feature exists for: a rule naming its own
     * `metadata.challenge_provider` got the *default* provider's interstitial,
     * so a visitor was asked to solve the wrong challenge and the pass token
     * they earned did not open the rule that stopped them. Signing the
     * provider token needed a private domain-separation prefix, so there was no
     * way to fix it here — it needed the library change that 2.26 made.
     *
     * `firewall:doctor` used to report per-plugin providers as unsupported.
     * That check is gone, because they are supported now.
     */
    private function interstitial(Request $request, ChallengeRequiredException $exception): string
    {
        try {
            return $exception->renderInterstitial($request);
        } catch (FirewallException) {
            // Thrown when no provider was resolved — which means the firewall
            // could not have rendered it either, and `Firewall::create()`
            // refuses to start in that state. Reaching here means the
            // configuration changed under a running worker. An empty body with
            // the challenge view is a poor page and a truthful one; throwing
            // would turn a challenge into a 500.
            return '';
        }
    }

    /**
     * Seconds until the pass token expires, read from its signed `exp` claim.
     *
     * The cookie has to expire with the token. One that outlived it would
     * leave a visitor holding a pass that is silently refused; one that
     * expired first would re-challenge somebody whose token was still good.
     *
     * ## Why not the posted `ttl`
     *
     * This used to read the `ttl` field the interstitial posts back, which is
     * the value the visitor's own browser proposes. Since 2.32 the library
     * decides the lifetime from a signed value carried in the interstitial and
     * ignores the posted one (2.30 clamped it first), but in `exception` mode
     * `ChallengeSolvedException` carries only the token — so the posted field
     * was still deciding the cookie's lifetime here, up to whatever a visitor
     * cared to type. The token's own claim is the value the firewall actually
     * enforces, and reading it needs nothing the visitor controls.
     */
    private function passLifetime(string $token): int
    {
        try {
            $expires = (($this->passes)())->inspect($token)['exp'] ?? null;
        } catch (FirewallException) {
            // No `challenge.secret` in the configuration. The token could not
            // have been minted without one, so this is a config changed under
            // a running worker; the default is the library's own ceiling.
            return self::DEFAULT_TTL;
        }

        // `max(1, …)` matches what the library does in `block` mode: a token
        // minted in the second before this ran is still a pass, and a zero
        // lifetime would make the cookie a deletion instead.
        return is_int($expires) ? max(1, $expires - time()) : self::DEFAULT_TTL;
    }

    /**
     * Render a view, falling back to plain text if it is missing.
     *
     * A published view that was deleted, or a `firewall.views.*` entry naming
     * a view that does not exist, must not turn a block into a 500 — the whole
     * point of the block is that this request is not to be served, and a 500 is
     * both the wrong status and a page that leaks a stack trace in debug mode.
     *
     * @param array<string, mixed> $data
     * @param array<string, string> $headers
     */
    private function render(string $view, array $data, int $status, array $headers = []): Response
    {
        if (!$this->views->exists($view)) {
            // The challenge interstitial is the page itself — a form the
            // visitor has to submit — so it is served as it is. Falling back
            // to the (absent) message instead used to hand every challenged
            // visitor a blank page with nothing to solve (#6). The body is the
            // library's own rendering, already escaped where it carries input.
            if (isset($data['body']) && is_string($data['body']) && $data['body'] !== '') {
                return new Response($data['body'], $status, ['Content-Type' => 'text/html; charset=utf-8'] + $headers);
            }

            $message = isset($data['message']) && is_string($data['message'])
                ? $data['message']
                : '';

            return new Response($message, $status, ['Content-Type' => 'text/plain; charset=utf-8'] + $headers);
        }

        return new Response(
            $this->views->make($view, $data)->render(),
            $status,
            ['Content-Type' => 'text/html; charset=utf-8'] + $headers
        );
    }

    /**
     * Should this client get JSON instead of a page?
     *
     * `expectsJson()` covers an explicit `Accept: application/json` and
     * Laravel's own AJAX detection. A visitor's browser navigating to a page
     * gets the page; an API client or SPA fetch gets a body it can parse
     * rather than an HTML document it will log as a parse error.
     */
    private function wantsJson(Request $request): bool
    {
        return $request->expectsJson();
    }

    /**
     * The headers that keep a firewall response out of every cache.
     *
     * The library's own set (2.34.1), used verbatim so the two cannot drift.
     * Every response written here is a decision about one visitor — a block,
     * a lockdown refusal, a redirect, a challenge, a pass token — and a cache
     * holding one serves it to everybody else. `no-store` alone was not
     * enough: some CDNs, Pantheon's Global CDN among them, cache a response
     * marked only that, and a cached challenge page hands every visitor the
     * same single-use challenge, so all but the first are refused in a loop.
     * `private` and `max-age=0` are what shared caches reliably honour;
     * `Surrogate-Control` and `CDN-Cache-Control` are for CDNs that read
     * those first.
     *
     * The HTML block and lockdown pages carried no cache header at all until
     * this, the same gap the library closed for its own block page.
     *
     * @return array<string, string>
     */
    private function noStoreHeaders(): array
    {
        return NoStore::HEADERS;
    }

    private function viewName(string $key): string
    {
        return $this->settings->text('firewall.views.' . $key, 'firewall::' . $key);
    }
}
