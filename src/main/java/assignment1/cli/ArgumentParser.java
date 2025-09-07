package assignment1.cli;

import java.io.File;

public class ArgumentParser {

    public static ArgumentBundle parse(String[] args) {
        if (args == null || args.length == 0) {
            throw new IllegalArgumentException("Missing operation: must be 'enc' or 'dec'");
        }

        ArgumentBundle bundle = new ArgumentBundle();

        // first arg: enc or dec
        if (args[0].equalsIgnoreCase("enc")) {
            bundle.encrypt = true;
        } else if (args[0].equalsIgnoreCase("dec")) {
            bundle.encrypt = false;
        } else {
            throw new IllegalArgumentException("First argument must be 'enc' or 'dec'");
        }

        // parse flags
        for (int i = 1; i < args.length; i++) {
            String flag = args[i];
            String next = (i + 1 < args.length) ? args[i + 1] : null;

            switch (flag) {
                case "-in":
                    if (next == null || next.startsWith("-")) {
                        throw new IllegalArgumentException("Input file (-in) is required");
                    }
                    bundle.inputFile = new File(next);
                    i++;
                    break;
                case "-out":
                    if (next == null || next.startsWith("-")) {
                        throw new IllegalArgumentException("Output file (-out) is required");
                    }
                    bundle.outputFile = new File(next);
                    i++;
                    break;
                case "-pass":
                    if (next == null || next.startsWith("-")) {
                        throw new IllegalArgumentException("Password (-pass) is required");
                    }
                    bundle.password = next;
                    i++;
                    break;
                case "-salt":
                    if (next == null || next.startsWith("-")) {
                        throw new IllegalArgumentException("Salt file (-salt) is required");
                    }
                    bundle.saltFile = new File(next);
                    i++;
                    break;
                case "-key":
                    if (next == null || next.startsWith("-")) {
                        throw new IllegalArgumentException("Key file (-key) is required");
                    }
                    bundle.keyFile = new File(next);
                    i++;
                    break;
                case "-iv":
                    if (next == null || next.startsWith("-")) {
                        throw new IllegalArgumentException("IV file (-iv) is required");
                    }
                    bundle.ivFile = new File(next);
                    i++;
                    break;
                case "-cipher":
                    if (next == null || next.startsWith("-")) {
                        throw new IllegalArgumentException("Cipher (-cipher) is required");
                    }
                    bundle.cipherSpec = next.toLowerCase();
                    i++;
                    break;
                default:
                    throw new IllegalArgumentException("Unknown argument: " + flag);
            }
        }

        // validate required arguments
        if (bundle.inputFile == null) {
            throw new IllegalArgumentException("Input file (-in) is required");
        }

        if (bundle.keyFile == null && bundle.password == null) {
            throw new IllegalArgumentException("Either -key or -pass must be provided");
        }

        if (bundle.password != null && bundle.saltFile == null) {
            throw new IllegalArgumentException("Salt (-salt) required when using -pass");
        }

        // require IV for all modes except ECB (we always expect an IV file for non-ECB modes)
        boolean requiresIv = true;
        String[] parts = bundle.cipherSpec.split("-");
        if (parts.length >= 3) {
            String mode = parts[2].toLowerCase();
            if ("ecb".equals(mode)) {
                requiresIv = false;
            }
        }
        if (requiresIv && bundle.ivFile == null) {
            throw new IllegalArgumentException("IV (-iv) is required for this cipher");
        }

        return bundle;
    }
}
