package com.depi.demo.notessecure;

import android.app.Activity;
import android.os.Bundle;
import android.widget.EditText;

/** Login screen done safely: no logging, nothing persisted, strong hashing only. */
public class MainActivity extends Activity {
    private EditText passField;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        passField = new EditText(this);
    }

    public byte[] verifier() throws Exception {
        char[] password = passField.getText().toString().toCharArray();
        return CryptoUtil.deriveKey(password, CryptoUtil.newSalt());
    }
}
