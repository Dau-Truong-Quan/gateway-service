package garden.quan.gatewayservice.filter;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Enforces JWT-based identity on gateway requests and forwards the user id
 * to downstream services in the user-id header.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class JwtUserIdHeaderFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(JwtUserIdHeaderFilter.class);
    private static final String AUTHORIZATION = "Authorization";
    private static final String BEARER_PREFIX = "Bearer ";
    private static final String USER_ID_CLAIM = "userId";
    private static final String USER_ID_HEADER = "user-id";

    private final ObjectMapper objectMapper;

    public JwtUserIdHeaderFilter(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        // Keep CORS preflight working because browsers do not send JWT for OPTIONS.
        return "OPTIONS".equalsIgnoreCase(request.getMethod());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        String authorization = request.getHeader(AUTHORIZATION);
        if (authorization == null || !authorization.startsWith(BEARER_PREFIX)) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Missing or invalid Authorization header");
            return;
        }

        String token = authorization.substring(BEARER_PREFIX.length()).trim();
        if (token.isEmpty()) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Missing bearer token");
            return;
        }

        String userId = extractUserId(token);
        if (userId == null || userId.isBlank()) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Missing userId in JWT");
            return;
        }

        MutableHeaderHttpServletRequest wrappedRequest = new MutableHeaderHttpServletRequest(request);
        wrappedRequest.putHeader(USER_ID_HEADER, userId);
        filterChain.doFilter(wrappedRequest, response);
    }

    private String extractUserId(String jwtToken) {
        String[] tokenParts = jwtToken.split("\\.");
        if (tokenParts.length != 3) {
            return null;
        }

        try {
            String payloadJson = new String(Base64.getUrlDecoder().decode(tokenParts[1]), StandardCharsets.UTF_8);
            JsonNode payloadNode = objectMapper.readTree(payloadJson);
            JsonNode userIdNode = payloadNode.get(USER_ID_CLAIM);
            if (userIdNode == null || userIdNode.isNull()) {
                return null;
            }

            String userId = userIdNode.asText();
            return userId == null ? null : userId.trim();
        } catch (IllegalArgumentException | IOException ex) {
            log.warn("Invalid JWT payload format", ex);
            return null;
        }
    }

    private static final class MutableHeaderHttpServletRequest extends HttpServletRequestWrapper {

        private final Map<String, String> customHeaders = new HashMap<>();

        private MutableHeaderHttpServletRequest(HttpServletRequest request) {
            super(request);
        }

        private void putHeader(String name, String value) {
            customHeaders.put(name, value);
        }

        @Override
        public String getHeader(String name) {
            String lowerHeaderName = name.toLowerCase(Locale.ROOT);
            for (Map.Entry<String, String> header : customHeaders.entrySet()) {
                if (header.getKey().toLowerCase(Locale.ROOT).equals(lowerHeaderName)) {
                    return header.getValue();
                }
            }
            return super.getHeader(name);
        }

        @Override
        public Enumeration<String> getHeaders(String name) {
            String customHeader = getHeader(name);
            if (customHeader != null && customHeaders.keySet().stream()
                    .anyMatch(key -> key.equalsIgnoreCase(name))) {
                return Collections.enumeration(List.of(customHeader));
            }
            return super.getHeaders(name);
        }

        @Override
        public Enumeration<String> getHeaderNames() {
            Set<String> headerNames = new LinkedHashSet<>();
            Enumeration<String> originalHeaderNames = super.getHeaderNames();
            while (originalHeaderNames.hasMoreElements()) {
                headerNames.add(originalHeaderNames.nextElement());
            }
            headerNames.addAll(customHeaders.keySet());
            return Collections.enumeration(new ArrayList<>(headerNames));
        }
    }
}
