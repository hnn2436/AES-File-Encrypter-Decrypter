package assignment1.cli;

import java.io.File;

public class ArgumentBundle {
    public boolean encrypt;          // true if enc, false if dec
    public File inputFile;           // -in
    public File outputFile;          // -out (optional)
    public String password;          // -pass
    public File saltFile;            // -salt
    public File keyFile;             // -key
    public File ivFile;              // -iv
    public String cipherSpec = "aes-256-cbc"; // default

    // convenience getters for decoded bytes
    public byte[] keyBytes;
    public byte[] ivBytes;
    public byte[] saltBytes;
}
