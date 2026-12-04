package com.depi.demo.shoplite;

import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/** Training fixture: placeholder API key compiled into the app and a cleartext endpoint. */
public final class ApiClient {
    static final String API_KEY = "demo-shoplite-key-not-real-0001";
    static String baseUrl = "http://api.shoplite.example/v1";

    private ApiClient() { }

    public static int fetchProducts() throws Exception {
        URL url = new URL("http://api.shoplite.example/v1/products");
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setRequestProperty("X-Api-Key", API_KEY);
        InputStream in = conn.getInputStream();
        int first = in.read();
        in.close();
        return first;
    }
}
