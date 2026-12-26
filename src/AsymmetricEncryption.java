import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import javax.crypto.Cipher;

public class AsymmetricEncryption {
    private static final String RSA_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";

    public static void main(String[] args) {
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
            keyPairGenerator.initialize(2048);
            KeyPair keyPair = keyPairGenerator.generateKeyPair();

            try (BufferedReader reader = new BufferedReader(new InputStreamReader(System.in))) {
                String choice;
                do {
                    System.out.println("Please choose an option: [encrypt, decrypt, exit]");
                    String line = reader.readLine();
                    if (line == null) {
                        break;
                    }
                    choice = line.trim();

                    if (choice.equalsIgnoreCase("encrypt")) {
                        System.out.println("Enter the file path to encrypt:");
                        String filePath = reader.readLine().trim();

                        byte[] encryptedData = encrypt(filePath, keyPair.getPublic());
                        Files.write(Paths.get("encrypted_file"), encryptedData);
                        System.out.println("Encrypted file created as 'encrypted_file'.");

                        byte[] publicKeyBytes = new X509EncodedKeySpec(keyPair.getPublic().getEncoded()).getEncoded();
                        byte[] privateKeyBytes = new PKCS8EncodedKeySpec(keyPair.getPrivate().getEncoded()).getEncoded();
                        Files.write(Paths.get("public_key"), publicKeyBytes);
                        Files.write(Paths.get("private_key"), privateKeyBytes);
                        System.out.println("Keys saved as 'public_key' and 'private_key'.");
                    } else if (choice.equalsIgnoreCase("decrypt")) {
                        System.out.println("Enter the encrypted file path:");
                        String encryptedFilePath = reader.readLine().trim();

                        System.out.println("Enter the decryption key file path:");
                        String decryptionKeyFilePath = reader.readLine().trim();

                        byte[] decryptedData = decrypt(encryptedFilePath, decryptionKeyFilePath);
                        Files.write(Paths.get("decrypted_file"), decryptedData);
                        System.out.println("Decrypted file created as 'decrypted_file'.");
                    }
                } while (!choice.equalsIgnoreCase("exit"));
            }

            System.out.println("Exiting...");
        } catch (IOException | RuntimeException e) {
            System.err.println("I/O Error: " + e.getMessage());
        } catch (Exception e) {
            System.err.println("Cryptographic Error: " + e.getMessage());
        }
    }

    private static byte[] encrypt(String filePath, PublicKey publicKey) throws Exception {
        Cipher cipher = Cipher.getInstance(RSA_TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, publicKey);

        Path inputPath = Paths.get(filePath);
        byte[] fileBytes = Files.readAllBytes(inputPath);
        return cipher.doFinal(fileBytes);
    }

    private static byte[] decrypt(String encryptedFilePath, String privateKeyFilePath) throws Exception {
        byte[] privateKeyBytes = Files.readAllBytes(Paths.get(privateKeyFilePath));
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(privateKeyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");

        PrivateKey privateKey = keyFactory.generatePrivate(keySpec);
        Cipher cipher = Cipher.getInstance(RSA_TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, privateKey);

        byte[] encryptedData = Files.readAllBytes(Paths.get(encryptedFilePath));
        return cipher.doFinal(encryptedData);
    }
}
