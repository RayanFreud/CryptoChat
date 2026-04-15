public class ServerInterceptorRejeu {

    private String storedMessage = null;
    private boolean replayDone = false;

    public ServerInterceptorRejeu() {
        System.out.println("[Server] Replay attack mode");
    }

    public String onMessageRelay(String message, int fromClient, int toClient) {
        System.out.println("[Server] Intercepted from Client " + fromClient + " to Client " + toClient + " : " + message);

        if (message.startsWith("MSG:")) {
            if (storedMessage == null) {
                storedMessage = message;
                System.out.println("[ATTACK] Stored first encrypted message for replay");
                return message;
            }

            if (!replayDone) {
                replayDone = true;
                System.out.println("[ATTACK] Replaying the first captured encrypted message");
                return storedMessage;
            }
        }

        return message;
    }
}