import java.io.ObjectInputStream;
import java.security.MessageDigest;
import java.sql.Statement;
import javax.crypto.Cipher;

class Example {
    void run(Statement stmt, String user, ObjectInputStream in) throws Exception {
        // ruleid: cra.java.weak-hash
        MessageDigest.getInstance("MD5");
        // ok: cra.java.weak-hash
        MessageDigest.getInstance("SHA-256");
        // ruleid: cra.java.weak-cipher
        Cipher.getInstance("DES/CBC/PKCS5Padding");
        // ruleid: cra.java.weak-cipher
        Cipher.getInstance("AES/ECB/PKCS5Padding");
        // ok: cra.java.weak-cipher
        Cipher.getInstance("AES/GCM/NoPadding");
        // ruleid: cra.java.runtime-exec
        Runtime.getRuntime().exec("ls " + user);
        // ok: cra.java.runtime-exec
        Runtime.getRuntime().exec("uptime");
        // ruleid: cra.java.sql-concat
        stmt.executeQuery("SELECT * FROM users WHERE name = '" + user + "'");
        // ok: cra.java.sql-concat
        stmt.executeQuery("SELECT 1");
        // ruleid: cra.java.object-deserialization
        in.readObject();
    }
}
