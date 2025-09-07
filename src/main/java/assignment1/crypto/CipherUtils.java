package assignment1.crypto;

import assignment1.cli.ArgumentBundle;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.NoSuchFileException;
import java.nio.file.AccessDeniedException;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Base64;

public class CipherUtils {

    public static final int PBKDF2_ITERATIONS = 65536;
    public static final int GCM_TAG_LENGTH = 128; // bits

    /** Load Base64 file with tolerant decoding for newlines. */
    public static byte[] loadBase64File(Path path) throws Exception {
        byte[] raw = Files.readAllBytes(path);
        try {
            // MIME decoder tolerates line breaks and is commonly used for file-based Base64
            return Base64.getMimeDecoder().decode(raw);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid Base64 input");
        }
    }

    /** Derive AES key from password + salt. */
    public static byte[] deriveKeyFromPassword(String password, byte[] salt, int keyLen) throws Exception {
        if (salt.length != 8) throw new IllegalArgumentException("Invalid salt length");
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, keyLen * 8);
        SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        return skf.generateSecret(spec).getEncoded();
    }

    /** Get key (from key file or PBKDF2). */
    public static SecretKey getSecretKey(ArgumentBundle args) throws Exception {
        byte[] keyBytes;
        if (args.keyFile != null) {
            try {
                keyBytes = loadBase64File(args.keyFile.toPath());
            } catch (NoSuchFileException e) {
                throw new NoSuchFileException("key file");
            } catch (AccessDeniedException e) {
                throw e;
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Invalid key");
            }
        } else {
            byte[] salt;
            try {
                salt = loadBase64File(args.saltFile.toPath());
            } catch (NoSuchFileException e) {
                throw new NoSuchFileException("salt file");
            } catch (AccessDeniedException e) {
                throw e;
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Invalid salt");
            }
            args.saltBytes = salt;
            keyBytes = deriveKeyFromPassword(args.password, salt, getKeySize(args.cipherSpec));
        }

        if (!(keyBytes.length == 16 || keyBytes.length == 24 || keyBytes.length == 32)) {
            throw new IllegalArgumentException("Invalid key length");
        }
        args.keyBytes = keyBytes;
        return new SecretKeySpec(keyBytes, "AES");
    }

    /** Get IV / parameter spec. */
    public static AlgorithmParameterSpec getParamSpec(ArgumentBundle args) throws Exception {
        if (args.cipherSpec.endsWith("ecb")) return null;

        byte[] iv;
        try {
            iv = loadBase64File(args.ivFile.toPath());
        } catch (NoSuchFileException e) {
            throw new NoSuchFileException("iv file");
        } catch (AccessDeniedException e) {
            throw e;
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid IV");
        }

        if (iv.length == 0) {
            throw new IllegalArgumentException("Invalid IV");
        }

        args.ivBytes = iv;

        String mode = args.cipherSpec.split("-")[2].toLowerCase();
        switch (mode) {
            case "gcm":
                // Allow provider-supported IV lengths (12 recommended, 16 also common).
                // Do not enforce a strict size here; let the provider validate.
                return new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            case "cbc":
            case "cfb":
            case "ofb":
            case "ctr":
                if (iv.length != 16) throw new IllegalArgumentException("Invalid IV length");
                return new IvParameterSpec(iv);
            default:
                return null; // ECB already handled
        }
    }

    /** Init cipher with correct transformation. */
    public static Cipher initCipher(ArgumentBundle args, int mode) throws Exception {
        SecretKey key = getSecretKey(args);
        AlgorithmParameterSpec paramSpec = getParamSpec(args);

        Cipher cipher;
        try {
            cipher = Cipher.getInstance(cipherSpecToJava(args.cipherSpec));
        } catch (Exception e) {
            throw new UnsupportedOperationException("Unsupported cipher: " + args.cipherSpec);
        }

        if (paramSpec != null) {
            cipher.init(mode, key, paramSpec);
        } else {
            cipher.init(mode, key);
        }
        return cipher;
    }

    /** Map key size from spec. */
    public static int getKeySize(String cipherSpec) {
        if (cipherSpec.startsWith("aes-128")) return 16;
        if (cipherSpec.startsWith("aes-192")) return 24;
        if (cipherSpec.startsWith("aes-256")) return 32;
        return 32;
    }

    /** Convert CLI cipher spec to JCE transformation. */
    public static String cipherSpecToJava(String spec) {
        String[] parts = spec.split("-");
        if (parts.length < 3) return "AES/CBC/PKCS5Padding";

        String mode = parts[2].toUpperCase();
        switch (mode) {
            case "GCM":
                return "AES/GCM/NoPadding";
            case "CTR":
            case "CFB":
            case "OFB":
                return "AES/" + mode + "/NoPadding";
            case "CBC":
            case "ECB":
                return "AES/" + mode + "/PKCS5Padding";
            default:
                throw new UnsupportedOperationException("Unsupported cipher: " + spec);
        }
    }
}
