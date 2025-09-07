package assignment1.crypto;

import assignment1.cli.ArgumentBundle;
import assignment1.cli.StatusCode;

import javax.crypto.Cipher;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystemException;
import java.io.IOException;

public class Encryptor {

    public static int run(ArgumentBundle args) {
        byte[] plaintext;
        try {
            plaintext = Files.readAllBytes(args.inputFile.toPath());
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

        byte[] ciphertext;
        try {
            Cipher cipher = CipherUtils.initCipher(args, Cipher.ENCRYPT_MODE);
            ciphertext = cipher.doFinal(plaintext);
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
            System.err.println("Error: encryption error");
            return StatusCode.ENCRYPTION_ERROR;
        } catch (UnsupportedOperationException e) {
            System.err.println("Error: unsupported cipher");
            return StatusCode.UNSUPPORTED_CIPHER;
        } catch (Exception e) {
            System.err.println("Error: encryption error");
            return StatusCode.ENCRYPTION_ERROR;
        }

        // write output
        try {
            if (args.outputFile != null) {
                Files.write(args.outputFile.toPath(), ciphertext);
            } else {
                System.out.write(ciphertext);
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
    }
}
