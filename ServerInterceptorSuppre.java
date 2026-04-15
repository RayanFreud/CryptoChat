public class ServerInterceptorSuppre {

    private boolean droppedOneMessage = false;

    public ServerInterceptorSuppre () {
        System.out.println("[Server] Drop attack mode");
    }

    public String onMessageRelay(String message, int fromClient, int toClient) {
        System.out.println("[Server] Intercepted from Client " + fromClient + " to Client " + toClient + " : " + message);

        if (message.startsWith("MSG:") && !droppedOneMessage) {
            droppedOneMessage = true;
            System.out.println("[ATTACK] Dropping the first encrypted message");
            return null;
        }

        return message;
    }
}