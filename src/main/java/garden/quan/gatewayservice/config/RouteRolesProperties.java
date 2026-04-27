package garden.quan.gatewayservice.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Maps Ant-style path patterns → required role.
 * Order matters: more specific patterns should be listed first in application.yml.
 */
@Configuration
@ConfigurationProperties(prefix = "security")
public class RouteRolesProperties {

    private Map<String, String> routeRoles = new LinkedHashMap<>();

    public Map<String, String> getRouteRoles() {
        return routeRoles;
    }

    public void setRouteRoles(Map<String, String> routeRoles) {
        this.routeRoles = routeRoles;
    }
}
