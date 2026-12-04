package com.depi.demo.shoplite;

import android.app.Activity;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.util.Log;
import android.widget.EditText;

/** Login screen. Training fixture: logs and stores the password in clear text. */
public class MainActivity extends Activity {
    private EditText userField;
    private EditText passField;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        userField = new EditText(this);
        passField = new EditText(this);
        Log.d("ShopLite", "MainActivity created");
    }

    public void login() {
        String user = userField.getText().toString();
        String password = passField.getText().toString();
        Log.d("ShopLite", "login attempt user=" + user + " password=" + password);

        SharedPreferences prefs = getSharedPreferences("session", MODE_PRIVATE);
        prefs.edit().putString("username", user).apply();
        prefs.edit().putString("password", password).apply();

        String hash = CryptoUtil.hashPassword(password);
        Log.v("ShopLite", "stored hash " + hash.length());
    }
}
