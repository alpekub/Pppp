package com.internetcontrol.safe;

import android.app.AppOpsManager;
import android.app.usage.NetworkStats;
import android.app.usage.NetworkStatsManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.ConnectivityManager;
import android.os.Process;
import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.util.*;

final class TrafficApps {
    static final class Row {
        final String pkg, label, key;
        final int uid;
        final long wifi, mobile;
        Row(String pkg, String label, int uid, long wifi, long mobile) {
            this.pkg=pkg; this.label=label; this.uid=uid; this.wifi=wifi; this.mobile=mobile;
            key=key(pkg);
        }
        Map<String,Object> payload() {
            Map<String,Object> data=new HashMap<>();
            data.put("packageName",pkg); data.put("label",label);
            data.put("wifi",wifi); data.put("mobile",mobile); return data;
        }
    }
    static String key(String pkg) {
        return Base64.encodeToString(pkg.getBytes(StandardCharsets.UTF_8),
            Base64.URL_SAFE|Base64.NO_WRAP|Base64.NO_PADDING);
    }
    static boolean permission(Context c) {
        AppOpsManager ops=c.getSystemService(AppOpsManager.class);
        return ops!=null && ops.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS,
            Process.myUid(),c.getPackageName())==AppOpsManager.MODE_ALLOWED;
    }
    // Deliberately exclude system, shared-UID and control apps. Only visible user-launchable packages.
    static boolean eligible(Context c,String pkg) {
        if(pkg==null || pkg.equals(c.getPackageName())) return false;
        PackageManager pm=c.getPackageManager();
        try {
            ApplicationInfo a=pm.getApplicationInfo(pkg,0);
            if((a.flags & (ApplicationInfo.FLAG_SYSTEM|ApplicationInfo.FLAG_UPDATED_SYSTEM_APP))!=0) return false;
            String[] shared=pm.getPackagesForUid(a.uid);
            return shared!=null && shared.length==1 && pkg.equals(shared[0])
                && pm.getLaunchIntentForPackage(pkg)!=null;
        } catch(PackageManager.NameNotFoundException|SecurityException ex) { return false; }
    }
    static List<Row> read(Context c) {
        if(!permission(c)) throw new SecurityException("Usage access");
        PackageManager pm=c.getPackageManager();
        NetworkStatsManager stats=c.getSystemService(NetworkStatsManager.class);
        if(stats==null) throw new IllegalStateException("Network stats unavailable");
        Calendar start=Calendar.getInstance();
        start.set(Calendar.HOUR_OF_DAY,0); start.set(Calendar.MINUTE,0);
        start.set(Calendar.SECOND,0); start.set(Calendar.MILLISECOND,0);
        long end=System.currentTimeMillis();
        List<Row> rows=new ArrayList<>(); Set<String> seen=new HashSet<>();
        Intent launcher=new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        for(ResolveInfo info:pm.queryIntentActivities(launcher,0)) {
            if(info.activityInfo==null) continue;
            ApplicationInfo app=info.activityInfo.applicationInfo;
            if(app==null || !seen.add(app.packageName) || !eligible(c,app.packageName)) continue;
            String label=app.loadLabel(pm).toString();
            if(label.length()>100) label=label.substring(0,100);
            if(label.isEmpty()) label=app.packageName;
            rows.add(new Row(app.packageName,label,app.uid,
                bytes(stats,ConnectivityManager.TYPE_WIFI,start.getTimeInMillis(),end,app.uid),
                bytes(stats,ConnectivityManager.TYPE_MOBILE,start.getTimeInMillis(),end,app.uid)));
        }
        rows.sort((a,b)->Long.compare(Math.max(0,b.wifi)+Math.max(0,b.mobile),Math.max(0,a.wifi)+Math.max(0,a.mobile)));
        return rows;
    }
    private static long bytes(NetworkStatsManager stats,int type,long start,long end,int uid) {
        NetworkStats data=null;
        try {
            data=stats.queryDetailsForUid(type,null,start,end,uid);
            if(data==null) return -1;
            long total=0; NetworkStats.Bucket bucket=new NetworkStats.Bucket();
            while(data.hasNextBucket()) {
                if(!data.getNextBucket(bucket)) return -1;
                total+=bucket.getRxBytes()+bucket.getTxBytes();
            }
            return Math.max(0,total);
        } catch(Exception ex) { return -1; }
        finally { if(data!=null) data.close(); }
    }
    static String format(Long n) {
        if(n==null || n<0) return "нет данных";
        if(n<1024) return n+" Б";
        if(n<1024L*1024) return String.format(Locale.getDefault(),"%.1f КБ",n/1024.0);
        if(n<1024L*1024*1024) return String.format(Locale.getDefault(),"%.1f МБ",n/(1024.0*1024));
        return String.format(Locale.getDefault(),"%.2f ГБ",n/(1024.0*1024*1024));
    }
}
