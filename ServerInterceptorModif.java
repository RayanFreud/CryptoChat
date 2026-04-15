public class ServerInterceptorModif {

    public ServerInterceptorModif() {
        System.out.println("[Server] ACTIVE ATTACK MODE (modification)");
    }

    public String onMessageRelay(String message, int fromClient, int toClient) {

        System.out.println("[ATTACK] Original message: " + message);

        // On modifie légèrement le message (flip d’un caractère)
        char[] chars = message.toCharArray();
        if (chars.length > 5) {
            chars[5] = (char)(chars[5] ^ 1); // petit bit flip
        }

        String modified = new String(chars);

        System.out.println("[ATTACK] Modified message: " + modified);

        return modified;
    }
}