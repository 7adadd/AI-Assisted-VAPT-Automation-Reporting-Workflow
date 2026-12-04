package com.depi.demo.shoplite;

import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebSettings;
import android.webkit.WebView;

/** Exported promo page. Training fixture: loads a caller-supplied URL with JavaScript on. */
public class PromoWebActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        WebView web = new WebView(this);
        WebSettings settings = web.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(true);
        String url = getIntent().getStringExtra("url");
        web.loadUrl(url);
        setContentView(web);
    }
}
