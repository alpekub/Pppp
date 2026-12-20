package com.internetcontrol.safe;

import android.app.*;
import android.content.Intent;
import android.net.VpnService;
import android.os.*;
import com.google.firebase.database.*;
import java.io.FileInputStream;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.HashSet;
import java.util.Collections;
import java.util.Iterator;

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
    private String lastAppId = "";
    private boolean wholeBlocked;
    private boolean trafficActive;
    private final Map<String,String> approved = new HashMap<>();
    private final Map<String,Long> deadlines = new HashMap<>();
    private final Runnable appExpiry = this::expireApps;
    private static ControlService instance;
    static String activeCode;

    // Called only from the visible owner screen after a local confirmation.
    static boolean approveTraffic(DatabaseReference ref,Map<String,String> packages) {
        ControlService service=instance;
        if(service==null || service.ending || !active || service.session==null ||
           !service.session.toString().equals(ref.toString())) return false;
        service.trafficActive=true;
        service.approved.clear();
        for(Map.Entry<String,String> entry:packages.entrySet()) {
            if(TrafficApps.permission(service) && TrafficApps.key(entry.getValue()).equals(entry.getKey()) && TrafficApps.eligible(service,entry.getValue()))
                service.approved.put(entry.getKey(),entry.getValue());
        }
        service.deadlines.clear();
        service.main.removeCallbacks(service.appExpiry);
        if(!service.wholeBlocked) service.rebuildApps();
        service.publishAppStatus("ready");
        return !service.ending;
    }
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
        instance=this; activeCode=code;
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
                if(commandId!=null && at!=null && block!=null && !commandId.equals(lastId)) {
                    lastId=commandId;
                    if(fresh(at)) {
                        if(block) blockInternet(); else restoreInternet();
                    }
                }
                if(ending) return;
                // If a report is removed or the usage grant revoked, restore its applications.
                boolean changed=false;
                Iterator<Map.Entry<String,String>> it=approved.entrySet().iterator();
                while(it.hasNext()) {
                    Map.Entry<String,String> a=it.next();
                    String pkg=snap.child("appReport").child("apps").child(a.getKey()).child("packageName").getValue(String.class);
                    if(!TrafficApps.permission(ControlService.this) || !a.getValue().equals(pkg)) {
                        if(deadlines.remove(a.getKey())!=null) changed=true;
                        it.remove();
                    }
                }
                if(changed && !wholeBlocked) { rebuildApps(); publishAppStatus("ready"); }
                DataSnapshot appCmd=snap.child("appCommand");
                String appId=appCmd.child("id").getValue(String.class);
                Long appAt=appCmd.child("at").getValue(Long.class);
                Boolean appBlock=appCmd.child("block").getValue(Boolean.class);
                String key=appCmd.child("key").getValue(String.class);
                Long seconds=appCmd.child("seconds").getValue(Long.class);
                if(appId!=null && appAt!=null && appBlock!=null && key!=null && seconds!=null && !appId.equals(lastAppId)) {
                    lastAppId=appId;
                    String pkg=approved.get(key);
                    if(!fresh(appAt) || wholeBlocked || pkg==null ||
                        !TrafficApps.eligible(ControlService.this,pkg) ||
                        (seconds!=60 && seconds!=180 && seconds!=300)) {
                        publishAppStatus("rejected"); return;
                    }
                    if(appBlock) {
                        // A repeated OFF does not extend an existing timer.
                        if(!deadlines.containsKey(key)) deadlines.put(key,SystemClock.elapsedRealtime()+seconds*1000L);
                    } else deadlines.remove(key);
                    rebuildApps();
                    publishAppStatus("ready");
                }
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
    private boolean fresh(long at) {
        long age=System.currentTimeMillis()-at;
        return age>=-60000 && age<=60000;
    }
    private void closeTunnel() {
        ParcelFileDescriptor old=tunnel; tunnel=null;
        if(old!=null) try { old.close(); } catch(Exception ignored) {}
    }
    private boolean openTunnel(Set<String> packages, boolean all) {
        if(ending) return false;
        try {
            Builder b=new Builder().setSession("Internet Control — временная блокировка")
                .addAddress("10.17.0.2",32).addRoute("0.0.0.0",0)
                .addAddress("fd42:17::2",128).addRoute("::",0).setBlocking(true);
            if(all) b.addDisallowedApplication(getPackageName());
            else {
                if(packages.isEmpty()) { closeTunnel(); return true; }
                for(String pkg:packages) b.addAllowedApplication(pkg);
            }
            ParcelFileDescriptor next=b.establish();
            if(next==null) { stopSession(); return false; }
            ParcelFileDescriptor old=tunnel; tunnel=next;
            if(old!=null) try { old.close(); } catch(Exception ignored) {}
            Thread worker=new Thread(()->{
                try(FileInputStream in=new FileInputStream(next.getFileDescriptor())) {
                    byte[] drop=new byte[65535];
                    while(in.read(drop)>=0) { /* Discard only; no traffic inspection or logging. */ }
                } catch(Exception ignored) {}
                main.post(()->{ if(tunnel==next && !ending) stopSession(); });
            },"temporary-firewall");
            worker.setDaemon(true); worker.start();
            return true;
        } catch(Exception ex) { stopSession(); return false; }
    }
    private void rebuildApps() {
        if(ending || wholeBlocked) return;
        main.removeCallbacks(appExpiry);
        long now=SystemClock.elapsedRealtime(); long next=Long.MAX_VALUE;
        Set<String> pkgs=new HashSet<>();
        Iterator<Map.Entry<String,Long>> it=deadlines.entrySet().iterator();
        while(it.hasNext()) {
            Map.Entry<String,Long> entry=it.next(); String pkg=approved.get(entry.getKey());
            if(entry.getValue()<=now || pkg==null || !TrafficApps.permission(this) || !TrafficApps.eligible(this,pkg)) {
                it.remove(); continue;
            }
            pkgs.add(pkg); next=Math.min(next,entry.getValue());
        }
        if(!openTunnel(pkgs,false)) return;
        notification(pkgs.isEmpty()?"Интернет разрешён • управление активно":
            "Временно ограничено приложений: "+pkgs.size()+" • нажмите для выхода");
        if(next!=Long.MAX_VALUE) main.postDelayed(appExpiry,Math.min(10000,Math.max(1,next-now)));
    }
    private void expireApps() {
        if(ending || wholeBlocked) return;
        long now=SystemClock.elapsedRealtime();
        boolean expired=false;
        for(Map.Entry<String,Long> entry:deadlines.entrySet()) {
            if(entry.getValue()<=now || !TrafficApps.permission(this) ||
               !TrafficApps.eligible(this,approved.get(entry.getKey()))) { expired=true;break; }
        }
        if(expired) { rebuildApps();publishAppStatus("ready"); }
        else if(!deadlines.isEmpty()) {
            long next=Collections.min(deadlines.values());
            main.postDelayed(appExpiry,Math.min(10000,Math.max(1,next-now)));
        }
    }
    private void publishAppStatus(String result) {
        if(ending || session==null || (!trafficActive && lastAppId.isEmpty())) return;
        Map<String,Object> state=new HashMap<>(); Map<String,Object> until=new HashMap<>();
        long elapsed=SystemClock.elapsedRealtime(), wall=System.currentTimeMillis();
        for(Map.Entry<String,Long> e:deadlines.entrySet())
            until.put(e.getKey(),wall+Math.max(0,e.getValue()-elapsed));
        state.put("id",lastAppId); state.put("result",result); state.put("until",until);
        session.child("appStatus").setValue(state).addOnFailureListener(e->stopSession());
    }
    private void blockInternet() {
        if(ending || wholeBlocked) return;
        deadlines.clear(); main.removeCallbacks(appExpiry);
        wholeBlocked=true;
        if(!openTunnel(Collections.emptySet(),true)) return;
        session.child("state").setValue("blocked");
        publishAppStatus("ready");
        notification("Интернет временно заблокирован • максимум 5 минут");
        main.postDelayed(restore,BLOCK_MS);
    }
    private void restoreInternet() {
        main.removeCallbacks(restore); main.removeCallbacks(appExpiry);
        deadlines.clear(); wholeBlocked=false; closeTunnel();
        if(!ending && session!=null) {
            session.child("state").setValue("ready");
            publishAppStatus("ready");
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
        approved.clear(); if(instance==this) { instance=null;activeCode=null; }
        active = false;
        stopForeground(STOP_FOREGROUND_REMOVE); stopSelf();
    }
    @Override public void onRevoke() { stopSession(); super.onRevoke(); }
    @Override public void onDestroy() { stopSession(); super.onDestroy(); }
}
