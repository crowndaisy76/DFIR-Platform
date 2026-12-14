import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.concurrent.Executors;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Isolated corporate edge gateway training service for DFIR log analysis (IR-01).
 * Logs incoming HTTP request metadata through Apache Log4j 2.14.1 to local disk
 * so analysts can correlate network PCAP, gateway logs, and host telemetry.
 */
public class CorpGatewayPortal {
    private static final Logger GATEWAY_LOG = LogManager.getLogger(CorpGatewayPortal.class);
    private static final Logger ACCESS_LOG = LogManager.getLogger("AccessLogger");

    public static void main(String[] args) throws Exception {
        int port = 8080;
        if (args.length > 0) {
            port = Integer.parseInt(args[0]);
        }
        HttpServer server = HttpServer.create(new InetSocketAddress("0.0.0.0", port), 0);
        server.createContext("/api/v1/health", new HealthHandler());
        server.createContext("/api/v1/status", new StatusHandler());
        server.createContext("/portal/login", new LoginHandler());
        server.createContext("/", new RootHandler());
        server.setExecutor(Executors.newFixedThreadPool(8));
        GATEWAY_LOG.info("CorpGatewayPortal starting on 0.0.0.0:{} (Java {})", port, System.getProperty("java.version"));
        server.start();
    }

    private static void logRequest(HttpExchange ex) {
        Headers hdr = ex.getRequestHeaders();
        String clientIp = ex.getRemoteAddress().getAddress().getHostAddress();
        String method = ex.getRequestMethod();
        URI uri = ex.getRequestURI();
        String path = uri.getRawPath();
        String query = uri.getRawQuery() != null ? uri.getRawQuery() : "";
        String userAgent = firstHeader(hdr, "User-Agent");
        String apiVersion = firstHeader(hdr, "X-Api-Version");
        String forwardedFor = firstHeader(hdr, "X-Forwarded-For");
        String ifModSince = firstHeader(hdr, "If-Modified-Since");

        ACCESS_LOG.info(
            "client={} method={} path={} query={} api_version={} xff={} if_modified_since={} ua={}",
            clientIp, method, path, query, apiVersion, forwardedFor, ifModSince, userAgent
        );

        if (!apiVersion.equals("-")) {
            GATEWAY_LOG.info("Gateway header X-Api-Version received from " + clientIp + ": " + apiVersion);
        }
        if (!ifModSince.equals("-")) {
            GATEWAY_LOG.info("Gateway header If-Modified-Since received from " + clientIp + ": " + ifModSince);
        }
        if (!forwardedFor.equals("-")) {
            GATEWAY_LOG.info("Gateway header X-Forwarded-For received from " + clientIp + ": " + forwardedFor);
        }
        if (!userAgent.equals("-")) {
            GATEWAY_LOG.info("Gateway User-Agent for " + path + ": " + userAgent);
        }
        if (!query.isEmpty()) {
            GATEWAY_LOG.info("Gateway query parameters for " + path + ": " + query);
        }
    }

    private static String firstHeader(Headers hdr, String name) {
        String v = hdr.getFirst(name);
        return (v == null || v.isEmpty()) ? "-" : v;
    }

    private static void sendResponse(HttpExchange ex, int status, String contentType, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.getResponseHeaders().set("Server", "CorpGateway/2.14.1");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    static class HealthHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            logRequest(ex);
            String json = "{\"status\":\"ok\",\"service\":\"CorpGateway\",\"version\":\"2.14.1\",\"utc\":\""
                + Instant.now().toString() + "\"}\n";
            sendResponse(ex, 200, "application/json; charset=utf-8", json);
        }
    }

    static class StatusHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            logRequest(ex);
            String json = "{\"node\":\"srv-edge01\",\"zone\":\"dmz-internal\",\"status\":\"online\",\"utc\":\""
                + Instant.now().toString() + "\"}\n";
            sendResponse(ex, 200, "application/json; charset=utf-8", json);
        }
    }

    static class LoginHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            logRequest(ex);
            String html = "<!doctype html><html><head><meta charset=\"utf-8\"><title>CorpGateway Edge Portal</title></head>"
                + "<body><h1>CorpGateway Edge Portal</h1>"
                + "<p>Internal Partner &amp; Maintenance Gateway (Build 2.14.1)</p>"
                + "<form method=\"post\" action=\"/portal/login\">"
                + "<label>Username <input name=\"username\" type=\"text\"></label><br>"
                + "<label>Password <input name=\"password\" type=\"password\"></label><br>"
                + "<button type=\"submit\">Sign In</button>"
                + "</form></body></html>\n";
            sendResponse(ex, 200, "text/html; charset=utf-8", html);
        }
    }

    static class RootHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange ex) throws IOException {
            logRequest(ex);
            String body = "CorpGateway Edge Service (srv-edge01) — endpoints: /portal/login, /api/v1/health, /api/v1/status\n";
            sendResponse(ex, 200, "text/plain; charset=utf-8", body);
        }
    }
}
