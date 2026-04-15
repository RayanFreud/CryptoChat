public class ServerInterceptorRot13 {

    public ServerInterceptorRot13() {
        System.out.println("[Server] MITM read attack mode enabled");
    }

    public String onMessageRelay(String message, int fromClient, int toClient) {
        System.out.println("[MITM] Intercepted message from Client " + fromClient + " to Client " + toClient + " : " + message);

        String clearText = rot13(message);
        System.out.println("[MITM] Message read in clear: " + clearText);

        // Relay unchanged so the chat still works
        return message;
    }

    private String rot13(String text) {
        StringBuilder result = new StringBuilder();

        for (char c : text.toCharArray()) {
            if (c >= 'a' && c <= 'z') {
                result.append((char) ((c - 'a' + 13) % 26 + 'a'));
            } else if (c >= 'A' && c <= 'Z') {
                result.append((char) ((c - 'A' + 13) % 26 + 'A'));
            } else {
                result.append(c);
            }
        }

        return result.toString();
    }
}