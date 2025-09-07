package assignment1.cli;

import assignment1.crypto.Encryptor;
import assignment1.crypto.Decryptor;

public class CLIApplication {

    public static int run(String[] argv) {
        ArgumentBundle args;
        try {
            args = ArgumentParser.parse(argv);
        } catch (IllegalArgumentException e) {
            System.err.println("Error: " + e.getMessage());
            return StatusCode.INVALID_ARGUMENTS;
        }

        // dispatch
        if (args.encrypt) {
            return Encryptor.run(args);
        } else {
            return Decryptor.run(args);
        }
    }

    public static void main(String[] args) {
        System.exit(run(args));
    }
}
