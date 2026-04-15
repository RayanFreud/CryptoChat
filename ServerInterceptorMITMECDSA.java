import java.security.*;
import java.security.spec.*;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

public class ServerInterceptorMITMECDSA {

    private static final String KEY_EXCHANGE_PREFIX = "KEYEX:";
    private static final String MESSAGE_PREFIX = "MSG:";
    private static final String CURVE_NAME = "secp256r1";

    private final Map<Integer, KeyPair> attackerKeyPairsForClients = new HashMap<>();

    public ServerInterceptorMITMECDSA() {
        System.out.println("[Server] MITM signed-ECDH attack mode enabled");
    }

    public String onMessageRelay(String message, int fromClient, int toClient) {
        try {
            if (message.startsWith(KEY_EXCHANGE_PREFIX)) {
                return handleSignedKeyExchange(message, fromClient, toClient);
            }

            if (message.startsWith(MESSAGE_PREFIX)) {
                System.out.println("[MITM] Encrypted application message seen, but no valid session can be established after signature failure.");
                return message;
            }

            return message;

        } catch (Exception e) {
            System.out.println("[MITM] Error while intercepting: " + e.getClass().getSimpleName() + " - " + e.getMessage());
            return null;
        }
    }

    private String handleSignedKeyExchange(String message, int fromClient, int toClient) throws Exception {
        System.out.println("[MITM] Intercepted signed public key from Client " + fromClient + " intended for Client " + toClient);

        String payload = message.substring(KEY_EXCHANGE_PREFIX.length());

        String[] parts = payload.split(":", 2);
        if (parts.length != 2) {
            throw new IllegalArgumentException("Invalid signed KEYEX format");
        }

        String originalPublicKeyB64 = parts[0];
        String originalSignatureB64 = parts[1];

        // Juste pour vérifier que la clé publique originale est bien parseable
        byte[] originalPublicKeyEncoded = Base64.getDecoder().decode(originalPublicKeyB64);
        KeyFactory keyFactory = KeyFactory.getInstance("EC");
        keyFactory.generatePublic(new X509EncodedKeySpec(originalPublicKeyEncoded));

        // Génère une fausse clé ECDH d'attaquant pour le client destinataire
        KeyPair attackerPairForToClient = getOrCreateAttackerKeyPair(toClient);
        String fakePublicKeyB64 = Base64.getEncoder().encodeToString(attackerPairForToClient.getPublic().getEncoded());

        System.out.println("[MITM] Replaced ECDH public key intended for Client " + toClient);
        System.out.println("[MITM] Reused original signature (which will now be invalid)");

        // On garde la signature originale, qui ne correspond plus à la clé remplacée
        // => le client destinataire doit rejeter la signature
        return KEY_EXCHANGE_PREFIX + fakePublicKeyB64 + ":" + originalSignatureB64;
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