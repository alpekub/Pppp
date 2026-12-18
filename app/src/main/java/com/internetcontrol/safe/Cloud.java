package com.internetcontrol.safe;

import android.content.Context;
import com.google.firebase.FirebaseApp;
import com.google.firebase.FirebaseOptions;
import com.google.firebase.auth.FirebaseAuth;
import com.google.firebase.database.FirebaseDatabase;
import org.json.JSONObject;

final class Cloud {
    static FirebaseApp app;
    static FirebaseAuth auth;
    static FirebaseDatabase db;
    static synchronized void init(Context context, String config, String dbUrl) throws Exception {
        if (app != null) return;
        JSONObject j = new JSONObject(config);
        JSONObject client = j.getJSONArray("client").getJSONObject(0);
        JSONObject info = client.getJSONObject("client_info");
        String packageName = info.getJSONObject("android_client_info").getString("package_name");
        if (!"com.internetcontrol.safe".equals(packageName)) throw new IllegalArgumentException("Неверное имя пакета Firebase");
        if (!dbUrl.matches("https://[a-z0-9-]+(\\.firebaseio\\.com|\\.[a-z0-9-]+\\.firebasedatabase\\.app)/?"))
            throw new IllegalArgumentException("Нужен HTTPS адрес Realtime Database");
        FirebaseOptions opts = new FirebaseOptions.Builder()
                .setApplicationId(info.getString("mobilesdk_app_id"))
                .setApiKey(client.getJSONArray("api_key").getJSONObject(0).getString("current_key"))
                .setProjectId(j.getJSONObject("project_info").getString("project_id"))
                .setDatabaseUrl(dbUrl).build();
        app = FirebaseApp.initializeApp(context.getApplicationContext(), opts, "internet-control");
        auth = FirebaseAuth.getInstance(app);
        db = FirebaseDatabase.getInstance(app);
    }
}
