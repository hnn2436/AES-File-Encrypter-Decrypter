package assignment1.crypto;

import assignment1.cli.ArgumentBundle;
import assignment1.cli.StatusCode;

import javax.crypto.Cipher;
import javax.crypto.AEADBadTagException;
import javax.crypto.BadPaddingException;
import javax.crypto.IllegalBlockSizeException;

import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystemException;
import java.io.IOException;

public class Decryptor {

    public static int run(ArgumentBundle args) {
        byte[] ciphertext;
        try {
            ciphertext = Files.readAllBytes(args.inputFile.toPath());
        } catch (NoSuchFileException e) {
            System.err.println("Error: input file does not exist");
            return StatusCode.FILE_NOT_FOUND;
        } catch (AccessDeniedException e) {
            System.err.println("Error: permission denied reading input file");
            return StatusCode.FILE_NOT_READABLE;
        } catch (IOException e) {
            System.err.println("Error: could not read input file");
            return StatusCode.FILE_NOT_READABLE;
        }

        Cipher cipher;
        try {
            cipher = CipherUtils.initCipher(args, Cipher.DECRYPT_MODE);
        } catch (NoSuchFileException e) {
            String msg = e.getMessage() == null ? "" : e.getMessage().toLowerCase();
            if (msg.contains("key")) System.err.println("Error: key file does not exist");
            else if (msg.contains("iv")) System.err.println("Error: iv file does not exist");
            else if (msg.contains("salt")) System.err.println("Error: salt file does not exist");
            else System.err.println("Error: required file does not exist");
            return StatusCode.FILE_NOT_FOUND;
        } catch (AccessDeniedException e) {
            System.err.println("Error: permission denied reading key/iv/salt file");
            return StatusCode.FILE_NOT_READABLE;
        } catch (IllegalArgumentException e) {
            String msg = e.getMessage() == null ? "" : e.getMessage().toLowerCase();
            if (msg.contains("key")) {
                System.err.println("Error: invalid key");
                return StatusCode.INVALID_KEY;
            }
            if (msg.contains("iv")) {
                System.err.println("Error: invalid iv");
                return StatusCode.INVALID_IV;
            }
            if (msg.contains("salt")) {
                System.err.println("Error: invalid salt");
                return StatusCode.INVALID_SALT;
            }
            System.err.println("Error: decryption error");
            return StatusCode.DECRYPTION_ERROR;
        } catch (UnsupportedOperationException e) {
            System.err.println("Error: unsupported cipher");
            return StatusCode.UNSUPPORTED_CIPHER;
        } catch (Exception e) {
            System.err.println("Error: decryption error");
            return StatusCode.DECRYPTION_ERROR;
        }

        // attempt decryption
        try {
            byte[] plaintext = cipher.doFinal(ciphertext);
            // write output
            try {
                if (args.outputFile != null) {
                    Files.write(args.outputFile.toPath(), plaintext);
                } else {
                    System.out.write(plaintext);
                }
                return StatusCode.SUCCESS;
            } catch (AccessDeniedException e) {
                System.err.println("Error: permission denied writing output file");
                return StatusCode.FILE_WRITE_ERROR;
            } catch (FileSystemException e) {
                System.err.println("Error: cannot write output file (directory or write error)");
                return StatusCode.FILE_WRITE_ERROR;
            } catch (IOException e) {
                System.err.println("Error: could not write output file");
                return StatusCode.FILE_WRITE_ERROR;
            }

        } catch (AEADBadTagException e) {
            // gcm authentication failure => definite decryption error
            System.err.println("Error: decryption error");
            return StatusCode.DECRYPTION_ERROR;
        } catch (BadPaddingException | IllegalBlockSizeException e) {
            // padding/auth failure: decide by mode
            String spec = args.cipherSpec == null ? "" : args.cipherSpec.toLowerCase();
            if (spec.contains("gcm") || spec.contains("cbc")) {
                // for cbc/gcm treat as decryption error
                System.err.println("Error: decryption error");
                return StatusCode.DECRYPTION_ERROR;
            } else if (spec.contains("ctr") || spec.contains("cfb") || spec.contains("ofb")) {
                // stream modes don't use padding — attempt to get bytes via update and succeed
                try {
                    byte[] fallback = cipher.update(ciphertext);
                    if (fallback == null) fallback = new byte[0];
                    if (args.outputFile != null) {
                        Files.write(args.outputFile.toPath(), fallback);
                    } else {
                        System.out.write(fallback);
                    }
                    return StatusCode.SUCCESS;
                } catch (AccessDeniedException ae) {
                    System.err.println("Error: permission denied writing output file");
                    return StatusCode.FILE_WRITE_ERROR;
                } catch (FileSystemException fe) {
                    System.err.println("Error: cannot write output file (directory or write error)");
                    return StatusCode.FILE_WRITE_ERROR;
                } catch (IOException io) {
                    System.err.println("Error: could not write output file");
                    return StatusCode.FILE_WRITE_ERROR;
                } catch (Exception ex) {
                    System.err.println("Error: decryption error");
                    return StatusCode.DECRYPTION_ERROR;
                }
            } else {
                System.err.println("Error: decryption error");
                return StatusCode.DECRYPTION_ERROR;
            }
        } catch (Exception e) {
            System.err.println("Error: decryption error");
            return StatusCode.DECRYPTION_ERROR;
        }
    }
}
