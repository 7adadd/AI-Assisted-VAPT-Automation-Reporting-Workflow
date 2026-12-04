package com.depi.demo.shoplite;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

/** Exported admin screen. Training fixture: trusts a caller-supplied extra for authorization. */
public class AdminActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        TextView view = new TextView(this);
        boolean isAdmin = getIntent().getBooleanExtra("is_admin", false);
        if (isAdmin) {
            view.setText("Admin dashboard: all customer orders");
        } else {
            view.setText("Access restricted");
        }
        setContentView(view);
    }
}
