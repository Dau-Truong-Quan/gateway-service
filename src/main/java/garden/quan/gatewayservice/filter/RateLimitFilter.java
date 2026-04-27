package garden.quan.gatewayservice.filter;

import io.github.resilience4j.ratelimiter.RateLimiter;
import io.github.resilience4j.ratelimiter.RateLimiterConfig;
import io.github.resilience4j.ratelimiter.RateLimiterRegistry;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;

/**
 * Rate limits each authenticated user to 50 requests per minute per API path.
 *
 * Uses Resilience4j RateLimiterRegistry to create one limiter per (userId, path) key.
 * Unauthenticated requests (/auth/**) are skipped — no X-User-Id attribute means
 * JwtAuthFilter hasn't set a user, so no limit applies.
 *
 * Runs after JwtAuthFilter (Order 2).
 */
@Component
@Order(2)
public class RateLimitFilter extends OncePerRequestFilter {

    private static final int    LIMIT_PER_PERIOD   = 50;
    private static final Duration REFRESH_PERIOD   = Duration.ofMinutes(1);
    private static final Duration TIMEOUT_DURATION = Duration.ZERO; // don't wait, reject immediately

    private final RateLimiterRegistry registry;

    public RateLimitFilter() {
        RateLimiterConfig config = RateLimiterConfig.custom()
                .limitForPeriod(LIMIT_PER_PERIOD)
                .limitRefreshPeriod(REFRESH_PERIOD)
                .timeoutDuration(TIMEOUT_DURATION)
                .build();

        this.registry = RateLimiterRegistry.of(config);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain chain)
            throws ServletException, IOException {

        String userId = (String) request.getAttribute("X-User-Id");

        // Unauthenticated requests (e.g. /auth/login) — no limit
        if (userId == null) {
            chain.doFilter(request, response);
            return;
        }

        // One rate limiter per userId + path
        String key = userId + ":" + request.getRequestURI();
        RateLimiter rateLimiter = registry.rateLimiter(key);

        if (rateLimiter.acquirePermission()) {
            chain.doFilter(request, response);
        } else {
            response.setStatus(429);
            response.setContentType("application/json");
            response.getWriter().write(
                "{\"error\": \"Too Many Requests\"," +
                " \"message\": \"Limit is " + LIMIT_PER_PERIOD + " requests per minute per endpoint.\"}"
            );
        }
    }
}
