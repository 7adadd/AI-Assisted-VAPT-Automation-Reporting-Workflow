package com.depi.demo.shoplite;

import android.app.Activity;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.os.Bundle;
import android.widget.EditText;

/** Product search. Training fixture: builds SQL by string concatenation. */
public class SearchActivity extends Activity {
    private EditText searchField;
    private SQLiteDatabase db;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        searchField = new EditText(this);
        db = openOrCreateDatabase("shop.db", MODE_PRIVATE, null);
        db.execSQL("CREATE TABLE IF NOT EXISTS customers(id INTEGER, email TEXT, password TEXT, card_number TEXT)");
    }

    public int search() {
        String term = searchField.getText().toString();
        Cursor c = db.rawQuery("SELECT * FROM products WHERE name = '" + term + "'", null);
        int n = c.getCount();
        c.close();
        return n;
    }
}
