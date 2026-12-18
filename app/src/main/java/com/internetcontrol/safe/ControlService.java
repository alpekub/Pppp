package com.internetcontrol.safe;

import android.app.*;
import android.content.Intent;
import android.net.VpnService;
import android.os.*;
import com.google.firebase.database.*;
import java.io.FileInputStream;
import java.util.HashMap;
import java.util.Map;

public class ControlService extends VpnService {
    static final String STOP = "com.internetcontrol.safe.STOP";
    static volatile boolean active = false;
    private static final long SESSION_MS = 30 * 60 * 1000L;
    private static final long BLOCK_MS = 5 * 60 * 1000L;
    private final Handler main = new Handler(Looper.getMainLooper());
    private DatabaseReference session;
    private ValueEventListener listener;
    private ValueEventListener connectionListener;
    private boolean wasConnected;
    private ParcelFileDescriptor tunnel;
    private String lastId = "";
    private boolean ending = false;
    private final Runnable expiry = this::stopSession;
    private final Runnable restore = this::stopSession;

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent == null || STOP.equals(intent.getAction())) { stopSession(); return START_NOT_STICKY; }
        if (active) return START_NOT_STICKY;
        String code = intent.getStringExtra("code");
        if (Cloud.db == null || Cloud.auth.getCurrentUser() == null || code == null || !code.matches("[a-f0-9]{32}")) {
            stopSelf(); return START_NOT_STICKY;
        }
        active = true;
        notification("Удалённое управление активно");
        session = Cloud.db.getReference("sessions").child(code);
        main.postDelayed(expiry, SESSION_MS);
        session.onDisconnect().removeValue();
        listener = new ValueEventListener() {
            @Override public void onDataChange(DataSnapshot snap) {
                if (ending) return;
                if (!snap.exists()) { stopSession(); return; }
                String owner = snap.child("owner").getValue(String.class);
                if (Cloud.auth.getCurrentUser() == null || !Cloud.auth.getCurrentUser().getUid().equals(owner)) { stopSession(); return; }
                if (snap.child("controller").getValue(String.class) == null) return;
                DataSnapshot cmd = snap.child("command");
                String commandId = cmd.child("id").getValue(String.class);
                Long at = cmd.child("at").getValue(Long.class);
                Boolean block = cmd.child("block").getValue(Boolean.class);
                if (commandId == null || at == null || block == null || commandId.equals(lastId)) return;
                lastId = commandId;
                long age = System.currentTimeMillis() - at;
                if (age > 60000 || age < -60000) return;
                if (block) blockInternet(); else restoreInternet();
            }
            @Override public void onCancelled(DatabaseError error) { stopSession(); }
        };
        session.addValueEventListener(listener);
        connectionListener = new ValueEventListener() {
            @Override public void onDataChange(DataSnapshot snap) {
                boolean connected = Boolean.TRUE.equals(snap.getValue(Boolean.class));
                if (connected) wasConnected = true;
                else if (wasConnected) stopSession();
            }
            @Override public void onCancelled(DatabaseError error) { stopSession(); }
        };
        Cloud.db.getReference(".info/connected").addValueEventListener(connectionListener);
        return START_NOT_STICKY;
    }

    private void notification(String message) {
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel("control","Управление интернетом",NotificationManager.IMPORTANCE_HIGH));
        PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class), PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        PendingIntent stop = PendingIntent.getService(this, 1, new Intent(this, ControlService.class).setAction(STOP), PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification n = new Notification.Builder(this, "control")
                .setSmallIcon(android.R.drawable.stat_sys_warning)
                .setContentTitle("Internet Control").setContentText(message)
                .setContentIntent(open).setOngoing(true)
                .addAction(new Notification.Action.Builder(null, "Вернуть интернет и выйти", stop).build())
                .build();
        startForeground(47, n);
    }
    private void blockInternet() {
        if (ending || tunnel != null) return;
        try {
            Builder builder = new Builder().setSession("Internet Control — временная блокировка")
              .addAddress("10.17.0.2",32).addRoute("0.0.0.0",0)
              .addAddress("fd42:17::2",128).addRoute("::",0)
              .setBlocking(true);
            builder.addDisallowedApplication(getPackageName());
            tunnel = builder.establish();
            if (tunnel == null) { stopSession(); return; }
            ParcelFileDescriptor current = tunnel;
            Thread worker = new Thread(() -> {
                try (FileInputStream input = new FileInputStream(current.getFileDescriptor())) {
                    byte[] drop = new byte[65535];
                    while (input.read(drop) >= 0) { /* Discard; no traffic inspection or logging. */ }
                } catch (Exception ignored) {
                    main.post(() -> { if (tunnel == current) stopSession(); });
                }
            }, "temporary-firewall");
            worker.setDaemon(true); worker.start();
            session.child("state").setValue("blocked");
            notification("Интернет временно заблокирован • максимум 5 минут");
            main.postDelayed(restore, BLOCK_MS);
        } catch (Exception e) { stopSession(); }
    }
    private void restoreInternet() {
        main.removeCallbacks(restore);
        ParcelFileDescriptor old = tunnel; tunnel = null;
        if (old != null) try { old.close(); } catch (Exception ignored) {}
        if (!ending && session != null) {
            session.child("state").setValue("ready");
            notification("Интернет разрешён • управление активно");
        }
    }
    private void stopSession() {
        if (ending) return;
        ending = true;
        main.removeCallbacksAndMessages(null);
        restoreInternet();
        if (connectionListener != null && Cloud.db != null) Cloud.db.getReference(".info/connected").removeEventListener(connectionListener);
        if (session != null) {
            if (listener != null) session.removeEventListener(listener);
            session.removeValue();
        }
        active = false;
        stopForeground(STOP_FOREGROUND_REMOVE); stopSelf();
    }
    @Override public void onRevoke() { stopSession(); super.onRevoke(); }
    @Override public void onDestroy() { stopSession(); super.onDestroy(); }
}
