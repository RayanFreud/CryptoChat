import java.security.*;
import java.security.spec.*;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

public class ServerInterceptorMITMCA {

    private static final String KEY_EXCHANGE_PREFIX = "KEYEX:";
    private static final String MESSAGE_PREFIX = "MSG:";
    private static final String CURVE_NAME = "secp256r1";

    private final Map<Integer, KeyPair> attackerKeyPairsForClients = new HashMap<>();

    public ServerInterceptorMITMCA() {
        System.out.println("[Server] MITM certificate attack mode enabled");
    }

    public String onMessageRelay(String message, int fromClient, int toClient) {
        try {
            if (message.startsWith(KEY_EXCHANGE_PREFIX)) {
                return handleMitmOnHandshake(message, fromClient, toClient);
            }

            if (message.startsWith(MESSAGE_PREFIX)) {
                System.out.println("[MITM] Application message seen, but session should not exist if handshake validation works.");
                return message;
            }

            return message;

        } catch (Exception e) {
            System.out.println("[MITM] Error while intercepting: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            return null;
        }
    }

    private String handleMitmOnHandshake(String message, int fromClient, int toClient) throws Exception {
        System.out.println("[MITM] Intercepted handshake from Client " + fromClient + " intended for Client " + toClient);

        String payload = message.substring(KEY_EXCHANGE_PREFIX.length());
        String[] parts = payload.split(":", 3);
        if (parts.length != 3) {
            throw new IllegalArgumentException("Invalid KEYEX format");
        }

        String originalEphemeralPubB64 = parts[0];
        String originalSignatureB64 = parts[1];
        String originalCertB64 = parts[2];

        // Parse juste pour s'assurer que la clé reçue est correcte
        byte[] originalPubBytes = Base64.getDecoder().decode(originalEphemeralPubB64);
        KeyFactory keyFactory = KeyFactory.getInstance("EC");
        keyFactory.generatePublic(new X509EncodedKeySpec(originalPubBytes));

        // Génère une fausse clé ECDH d'attaquant
        KeyPair attackerPair = getOrCreateAttackerKeyPair(toClient);
        String fakeEphemeralPubB64 = Base64.getEncoder().encodeToString(attackerPair.getPublic().getEncoded());

        System.out.println("[MITM] Replaced ephemeral ECDH public key for Client " + toClient);
        System.out.println("[MITM] Reused original signature and original certificate");
        System.out.println("[MITM] This should trigger signature verification failure on the client");

        // Le certificat reste celui du vrai client
        // La signature reste celle de la vraie clé
        // Mais la clé ECDH a été remplacée => signature invalide
        return KEY_EXCHANGE_PREFIX + fakeEphemeralPubB64 + ":" + originalSignatureB64 + ":" + originalCertB64;
    }

    private KeyPair getOrCreateAttackerKeyPair(int clientId) throws Exception {
        KeyPair keyPair = attackerKeyPairsForClients.get(clientId);

        if (keyPair == null) {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
            keyPairGenerator.initialize(new ECGenParameterSpec(CURVE_NAME));
            keyPair = keyPairGenerator.generateKeyPair();
            attackerKeyPairsForClients.put(clientId, keyPair);

            System.out.println("[MITM] Generated attacker ECDH key pair for Client " + clientId);
        }

        return keyPair;
    }
}