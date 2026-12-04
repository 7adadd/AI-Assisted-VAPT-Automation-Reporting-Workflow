package com.depi.demo.shoplite;

import android.os.Environment;
import java.io.File;
import java.io.FileWriter;

/** Training fixture: writes the card number to shared external storage. */
public final class ReceiptExporter {
    private ReceiptExporter() { }

    public static void export(String orderId, String cardNumber) throws Exception {
        File dir = Environment.getExternalStorageDirectory();
        FileWriter w = new FileWriter(new File(dir, "receipt-" + orderId + ".txt"));
        w.write("Order: " + orderId + "\nCard: " + cardNumber + "\n");
        w.close();
    }
}
