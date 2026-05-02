package garden.quan.gatewayservice.filter;

import garden.quan.gatewayservice.config.RouteRolesProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.util.Map;

/**
 * Validates the Bearer JWT on every request except /auth/** and OPTIONS pre-flights.
 * On success, injects the X-User-Id header so downstream services can trust the caller identity.
 */
@Component
@Order(1)
public class JwtAuthFilter extends OncePerRequestFilter {

    @Value("${jwt.secret}")
    private String secret;

    private final RouteRolesProperties routeRoles;
    private final AntPathMatcher pathMatcher = new AntPathMatcher();

    public JwtAuthFilter(RouteRolesProperties routeRoles) {
        this.routeRoles = routeRoles;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain chain)
            throws ServletException, IOException {

        String path = request.getRequestURI();

        // Pass through: auth endpoints and CORS pre-flights always bypass JWT checks.
        if (path.startsWith("/auth/") || "OPTIONS".equalsIgnoreCase(request.getMethod())) {
            chain.doFilter(request, response);
            return;
        }

        // Check role requirement first. Paths mapped to NONE (or not mapped at all)
        // are public and pass through without a token — the downstream service
        // enforces its own fine-grained security on writes.
        String requiredRole = findRequiredRole(path);
        if (requiredRole == null || "NONE".equalsIgnoreCase(requiredRole)) {
            chain.doFilter(request, response);
            return;
        }

        // Role required — validate Bearer token.
        String authHeader = request.getHeader("Authorization");
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            sendUnauthorized(response, "Missing or invalid Authorization header");
            return;
        }

        String token = authHeader.substring(7);
        try {
            Claims claims = Jwts.parser()
                    .verifyWith(getKey())
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();

            String userRole = claims.get("role", String.class);

            // ADMIN passes every role check.
            if (!"ADMIN".equals(userRole) && !requiredRole.equals(userRole)) {
                sendForbidden(response, "Insufficient role: " + requiredRole + " required");
                return;
            }

            // Forward the verified identity to downstream services.
            request.setAttribute("X-User-Id", claims.getSubject());
            request.setAttribute("X-User-Role", userRole);
            chain.doFilter(request, response);

        } catch (JwtException e) {
            sendUnauthorized(response, "Invalid or expired token");
        }
    }

    /**
     * Returns the role required for the first pattern that matches this path,
     * or null if no rule applies (open route).
     */
    private String findRequiredRole(String path) {
        for (Map.Entry<String, String> entry : routeRoles.getRouteRoles().entrySet()) {
            if (pathMatcher.match(entry.getKey(), path)) {
                return entry.getValue();
            }
        }
        return null;
    }

    private void sendUnauthorized(HttpServletResponse response, String message) throws IOException {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\": \"" + message + "\"}");
    }

    private void sendForbidden(HttpServletResponse response, String message) throws IOException {
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\": \"" + message + "\"}");
    }

    private SecretKey getKey() {
        byte[] keyBytes = Decoders.BASE64.decode(secret);
        return Keys.hmacShaKeyFor(keyBytes);
    }
}
