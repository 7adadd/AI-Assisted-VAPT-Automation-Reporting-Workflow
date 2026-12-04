package com.depi.demo.notessecure;

import android.app.Activity;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.os.Bundle;
import android.widget.EditText;

/** Search done safely: parameterised query with selection args. */
public class SearchActivity extends Activity {
    private EditText searchField;
    private SQLiteDatabase db;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        searchField = new EditText(this);
        db = openOrCreateDatabase("notes.db", MODE_PRIVATE, null);
        db.execSQL("CREATE TABLE IF NOT EXISTS notes(id INTEGER, title TEXT, body TEXT)");
    }

    public int search() {
        String term = searchField.getText().toString();
        Cursor c = db.rawQuery("SELECT id, title FROM notes WHERE title = ?", new String[]{term});
        int n = c.getCount();
        c.close();
        return n;
    }
}
