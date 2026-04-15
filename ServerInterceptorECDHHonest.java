public class ServerInterceptorECDHHonest {

    public ServerInterceptorECDHHonest() {
        System.out.println("[Server] Honest relay mode");
    }

    public String onMessageRelay(String message, int fromClient, int toClient) {
        System.out.println("[Server] Relaying from Client " + fromClient + " to Client " + toClient + " : " + message);
        return message;
    }

}
