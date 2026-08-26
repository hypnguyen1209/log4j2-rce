import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;

import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.util.FilteredObjectInputStream;

public class HttpLogReceiver {

    public static void main(String[] args) throws Exception {
        int port = 8000;
        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);
        server.createContext("/log", HttpLogReceiver::handleLog);
        server.setExecutor(null);
        server.start();
        System.out.println("[server] listening on :" + port);
    }

    private static void handleLog(HttpExchange ex) throws IOException {
        if (!"POST".equals(ex.getRequestMethod())) {
            respond(ex, 405, "Method Not Allowed");
            return;
        }
        try (FilteredObjectInputStream fois =
                     new FilteredObjectInputStream(ex.getRequestBody())) {
            Object obj = fois.readObject();
            if (obj instanceof LogEvent) {
                LogEvent event = (LogEvent) obj;
                String msg = event.getMessage().getFormattedMessage();
                System.out.println("[server] " + event.getLevel() + " " + msg);
                respond(ex, 200, "OK: " + msg);
            } else {
                respond(ex, 400, "Not a LogEvent");
            }
        } catch (Exception e) {
            System.err.println("[server] " + e.getClass().getSimpleName()
                    + ": " + e.getMessage());
            respond(ex, 400, e.getClass().getSimpleName() + ": " + e.getMessage());
        }
    }

    private static void respond(HttpExchange ex, int code, String body)
            throws IOException {
        byte[] b = body.getBytes();
        ex.sendResponseHeaders(code, b.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(b); }
    }
}
