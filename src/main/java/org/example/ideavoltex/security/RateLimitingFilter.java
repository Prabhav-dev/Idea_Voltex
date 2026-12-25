package org.example.ideavoltex.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory fixed-window rate limiter protecting authentication and transfer endpoints
 * against brute-force and abuse.
 */
@Component
public class RateLimitingFilter extends OncePerRequestFilter {

    private static final int AUTH_MAX_REQUESTS_PER_MIN = 15;
    private static final int API_MAX_REQUESTS_PER_MIN = 40;
    private static final long WINDOW_SECONDS = 60;

    private final Map<String, WindowCounter> counters = new ConcurrentHashMap<>();

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        String path = request.getRequestURI();
        String method = request.getMethod();

        boolean isAuthPost = "POST".equalsIgnoreCase(method) && ("/login".equals(path) || "/signup".equals(path));
        boolean isApi = path.startsWith("/api/");

        if (!isAuthPost && !isApi) {
            filterChain.doFilter(request, response);
            return;
        }

        int limit = isAuthPost ? AUTH_MAX_REQUESTS_PER_MIN : API_MAX_REQUESTS_PER_MIN;
        String bucketKey = extractClientIp(request) + ":" + (isAuthPost ? "AUTH" : "API");

        if (!allowRequest(bucketKey, limit)) {
            if (isApi) {
                response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
                response.setContentType("application/json");
                response.getWriter().write("{\"error\":\"Rate limit exceeded. Please wait before retrying.\"}");
            } else {
                response.sendRedirect(path + "?rateLimited=true");
            }
            return;
        }

        filterChain.doFilter(request, response);
    }

    private boolean allowRequest(String key, int limit) {
        long now = Instant.now().getEpochSecond();
        WindowCounter counter = counters.compute(key, (k, existing) -> {
            if (existing == null || now - existing.windowStart >= WINDOW_SECONDS) {
                return new WindowCounter(now, 1);
            }
            existing.count++;
            return existing;
        });
        return counter.count <= limit;
    }

    private String extractClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }

    private static final class WindowCounter {
        final long windowStart;
        int count;

        WindowCounter(long windowStart, int count) {
            this.windowStart = windowStart;
            this.count = count;
        }
    }
}
