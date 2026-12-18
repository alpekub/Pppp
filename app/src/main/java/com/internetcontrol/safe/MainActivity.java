package com.internetcontrol.safe;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.VpnService;
import android.net.Uri;
import android.location.Location;
import android.location.LocationListener;
import android.location.LocationManager;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.util.Base64;
import android.view.View;
import android.widget.*;
import com.google.firebase.database.*;
import java.io.*;
import java.security.SecureRandom;
import java.util.*;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public class MainActivity extends Activity {
    private static final int VPN = 11, CONFIG = 12, NOTIFY = 13, LOCATION = 14;
    private static final int BACKGROUND = Color.rgb(241,245,249), INK = Color.rgb(13,32,51), GREEN = Color.rgb(4,116,87), BLUE = Color.rgb(25,79,158);
    private LinearLayout page;
    private SharedPreferences prefs;
    private DatabaseReference watching;
    private ValueEventListener watch;
    private String localCode;
    private boolean pending;
    private boolean unlocked = false;
    private LocationManager locationManager;
    private LocationListener locationListener;
    private final Handler geoHandler = new Handler(Looper.getMainLooper());
    private DatabaseReference geoRef;
    private String geoRequestId;
    private long geoRequestAt;
    private boolean waitingLocationPermission;
    private boolean visible;

    @Override public void onCreate(Bundle b) {
        super.onCreate(b); prefs = getSharedPreferences("local", MODE_PRIVATE); home();
    }

    private void base(String title, String subtitle) {
        cancelLocation();
        ScrollView scroll = new ScrollView(this); scroll.setFillViewport(true);
        page = new LinearLayout(this); page.setOrientation(LinearLayout.VERTICAL); page.setPadding(dp(22),dp(34),dp(22),dp(26));
        page.setBackgroundColor(BACKGROUND);
        scroll.addView(page); setContentView(scroll);
        label(title,31,INK); label(subtitle,15,Color.DKGRAY);
        button("Вернуть интернет и прекратить управление",GREEN,() -> {
            cancelLocation();
            stopService(new Intent(this, ControlService.class));
            if (localCode != null && Cloud.db != null) Cloud.db.getReference("sessions").child(localCode).removeValue();
            localCode = null; pending = false; detach(); home(); toast("Локальное управление прекращено");
        });
    }
    private int dp(int n) { return (int)(n*getResources().getDisplayMetrics().density+0.5f); }
    private TextView label(String s, int size, int color) {
        TextView t = new TextView(this); t.setText(s); t.setTextSize(size); t.setTextColor(color);
        t.setPadding(0,dp(9),0,dp(9)); page.addView(t); return t;
    }
    private Button button(String text, int color, Runnable r) {
        Button b = new Button(this); b.setText(text); b.setAllCaps(false); b.setTextColor(Color.WHITE);
        b.setBackgroundTintList(android.content.res.ColorStateList.valueOf(color));
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(-1,dp(52)); p.topMargin=dp(9);
        page.addView(b,p); b.setOnClickListener(v -> r.run()); return b;
    }
    private EditText field(String hint, boolean password) {
        EditText e = new EditText(this); e.setHint(hint); e.setTextColor(INK);
        e.setSingleLine(true); e.setInputType(password ? InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD : InputType.TYPE_CLASS_TEXT);
        page.addView(e,new LinearLayout.LayoutParams(-1,dp(54))); return e;
    }
    private void toast(String s) { Toast.makeText(this,s,Toast.LENGTH_LONG).show(); }
    private void detach() { if (watching != null && watch != null) watching.removeEventListener(watch); watching=null; watch=null; }
    private void home() {
        detach();
        base("Internet Control", "Управление только с разрешения владельца. Не скрывает приложение и не препятствует локальному выходу.");
        label(ControlService.active ? "Управление активно" : "Управление не активно", 19, INK);
        if (ControlService.active && localCode != null && Cloud.db != null)
            button("Открыть текущий сеанс", BLUE, () -> targetScreen(Cloud.db.getReference("sessions").child(localCode),localCode));
        button(prefs.contains("pin") ? "Войти в настройки" : "Создать PIN настройки", BLUE, this::pinDialog);
        label("PIN защищает настройки, но не кнопку восстановления.",14,Color.DKGRAY);
    }
    private String hash(String pin, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(pin.toCharArray(),salt,100000,256);
        byte[] h = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        spec.clearPassword(); return Base64.encodeToString(h,Base64.NO_WRAP);
    }
    private void pinDialog() {
        EditText e = new EditText(this); e.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        boolean existing = prefs.contains("pin");
        new AlertDialog.Builder(this).setTitle(existing?"Введите PIN":"Задайте PIN (4–8 цифр)")
            .setView(e).setNegativeButton("Отмена",null).setPositiveButton("Продолжить",(d,w) -> {
                String p=e.getText().toString();
                if (!p.matches("[0-9]{4,8}")) { toast("Нужен PIN из 4–8 цифр"); return; }
                try {
                    if (existing) {
                        byte[] salt=Base64.decode(prefs.getString("salt",""),Base64.NO_WRAP);
                        if (!java.security.MessageDigest.isEqual(hash(p,salt).getBytes(java.nio.charset.StandardCharsets.UTF_8),prefs.getString("pin","").getBytes(java.nio.charset.StandardCharsets.UTF_8))) { toast("Неверный PIN"); return; }
                    } else {
                        byte[] salt=new byte[24]; new SecureRandom().nextBytes(salt);
                        prefs.edit().putString("salt",Base64.encodeToString(salt,Base64.NO_WRAP)).putString("pin",hash(p,salt)).apply();
                    }
                    unlocked=true; settings();
                } catch(Exception ex) { toast("Не удалось обработать PIN"); }
            }).show();
    }

    private void settings() {
        detach();
        base("Настройки", "Для первого подключения импортируйте конфигурацию собственного проекта Firebase на обоих телефонах.");
        if (!prefs.contains("config")) {
            button("Импортировать google-services.json",BLUE,() -> {
                Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE);
                startActivityForResult(i,CONFIG);
            });
            label("После импорта укажите URL Realtime Database.",15,Color.DKGRAY);
        } else {
            EditText url=field("https://…firebaseio.com",false); url.setText(prefs.getString("db",""));
            button("Подключиться к Firebase",BLUE,() -> {
                String u=url.getText().toString().trim();
                try {
                    Cloud.init(this,prefs.getString("config",""),u);
                    prefs.edit().putString("db",u).apply();
                    if (Cloud.auth.getCurrentUser()!=null) modes();
                    else Cloud.auth.signInAnonymously().addOnCompleteListener(this,t -> {
                        if(t.isSuccessful()) modes(); else toast("Ошибка авторизации Firebase: включите Anonymous Auth");
                    });
                } catch(Exception ex) { toast("Проверьте конфигурацию и URL: "+ex.getMessage()); }
            });
            button("Заблокировать настройки",INK,() -> { unlocked=false;home(); });
        }
    }
    private void modes() {
        detach();
        base("Выберите режим", "Оба телефона используют один Firebase-проект. Сеанс создаётся только на управляемом устройстве.");
        button("Этот телефон — управляемый",BLUE,() -> {
            if (ControlService.active) { if(localCode!=null) targetScreen(Cloud.db.getReference("sessions").child(localCode),localCode); else toast("Сначала завершите текущий сеанс"); return; }
            new AlertDialog.Builder(this).setTitle("Разрешить удалённое управление?")
                .setMessage("Сеанс действует до 30 минут. Интернет может блокироваться максимум на 5 минут за команду; по истечении этого времени сеанс завершится. Вы всегда можете завершить сеанс и восстановить доступ без PIN.")
                .setNegativeButton("Нет",null).setPositiveButton("Согласен, начать",(d,w) -> beginPermission()).show();
        });
        button("Этот телефон — управляющий",BLUE,this::controller);
        button("Заблокировать настройки",INK,() -> { unlocked=false;home(); });
    }
    private void beginPermission() {
        if (Build.VERSION.SDK_INT>=33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS},NOTIFY); return;
        }
        if (!getSystemService(android.app.NotificationManager.class).areNotificationsEnabled()) {
            toast("Разрешите уведомления: управление должно быть видимым"); return;
        }
        Intent permission=VpnService.prepare(this);
        if(permission!=null) startActivityForResult(permission,VPN); else createSession();
    }
    @Override public void onRequestPermissionsResult(int r,String[] p,int[] g) {
        super.onRequestPermissionsResult(r,p,g);
        if(r==LOCATION) {
            waitingLocationPermission=false;
            if(geoRef!=null && geoRequestId!=null && hasLocationPermission()) { if(visible) captureLocation(); }
            else { cancelLocation(); toast("Геолокация не передана: разрешение не предоставлено"); }
            return;
        }
        if(r==NOTIFY && g.length>0 && g[0]==PackageManager.PERMISSION_GRANTED) beginPermission();
        else if(r==NOTIFY) toast("Без видимых уведомлений управление не запускается");
    }
    @Override protected void onActivityResult(int request,int result,Intent data) {
        super.onActivityResult(request,result,data);
        if (request==VPN && result==RESULT_OK) createSession();
        if (request==CONFIG && result==RESULT_OK && data!=null && data.getData()!=null) {
            try(InputStream in=getContentResolver().openInputStream(data.getData()); ByteArrayOutputStream out=new ByteArrayOutputStream()) {
                byte[] b=new byte[4096]; int n; while((n=in.read(b))!=-1) { out.write(b,0,n); if(out.size()>1000000) throw new IOException("Файл большой"); }
                String json=out.toString("UTF-8"); new org.json.JSONObject(json);
                prefs.edit().putString("config",json).apply(); settings();
            } catch(Exception e) { toast("Не удалось прочитать файл конфигурации"); }
        }
    }
    private void createSession() {
        if(pending || Cloud.auth.getCurrentUser()==null) return;
        pending=true; byte[] b=new byte[16]; new SecureRandom().nextBytes(b);
        StringBuilder token=new StringBuilder(); for(byte v:b)token.append(String.format(Locale.ROOT,"%02x",v&255));
        String code=token.toString(); DatabaseReference ref=Cloud.db.getReference("sessions").child(code);
        Map<String,Object> data=new HashMap<>(); data.put("owner",Cloud.auth.getCurrentUser().getUid()); data.put("state","waiting");
        ref.setValue(data).addOnCompleteListener(this,t -> {
            if(!pending) { if(t.isSuccessful())ref.removeValue(); return; }
            pending=false;
            if(!t.isSuccessful()){toast("Не удалось создать сеанс. Проверьте Firebase rules.");return;}
            localCode=code;
            startForegroundService(new Intent(this,ControlService.class).putExtra("code",code));
            targetScreen(ref,code);
        });
    }
    private void targetScreen(DatabaseReference ref,String code) {
        detach(); base("Управляемый телефон","Передайте этот одноразовый код только доверенному человеку. Затем подтвердите его запрос.");
        TextView token=label(code,18,INK); token.setTextIsSelectable(true);
        button("Скопировать код",BLUE,() -> {
            ((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(android.content.ClipData.newPlainText("Internet Control code",code));
            toast("Код скопирован");
        });
        TextView status=label("Ожидание запроса…",18,INK);
        Button approve=button("Подтвердить подключение",GREEN,() -> {});
        approve.setEnabled(false);
        TextView geoStatus=label("Геолокация не передаётся без вашего подтверждения.",15,INK);
        Button share=button("Поделиться текущим местоположением",BLUE,()->{});
        share.setEnabled(false);
        Button erase=button("Удалить переданную точку и запрос",INK,()->{
            cancelLocation();
            Map<String,Object> updates=new HashMap<>();
            updates.put("location",null);updates.put("locationRequest",null);
            ref.updateChildren(updates).addOnCompleteListener(this,t->toast(t.isSuccessful()?"Точка удалена":"Не удалось удалить точку; завершите сеанс"));
        });
        erase.setEnabled(false);
        watching=ref; watch=new ValueEventListener(){
            @Override public void onDataChange(DataSnapshot s){
                if(!s.exists()){status.setText("Сеанс завершён");approve.setEnabled(false);share.setEnabled(false);erase.setEnabled(false);cancelLocation();return;}
                String join=s.child("join").getValue(String.class), paired=s.child("controller").getValue(String.class);
                String state=s.child("state").getValue(String.class);
                if(paired!=null){
                    status.setText("Подключено • "+state);approve.setEnabled(false);
                    String requestId=s.child("locationRequest").child("id").getValue(String.class);
                    Long requestAt=s.child("locationRequest").child("at").getValue(Long.class);
                    String sharedId=s.child("location").child("requestId").getValue(String.class);
                    erase.setEnabled(requestId!=null || sharedId!=null);
                    boolean fresh=requestId!=null && requestAt!=null && System.currentTimeMillis()-requestAt<120000 && System.currentTimeMillis()-requestAt>=-60000 && !requestId.equals(sharedId);
                    share.setEnabled(fresh && locationListener==null);
                    geoStatus.setText(fresh?"Получен запрос геолокации. Вы можете поделиться одной точкой или отказаться.":sharedId!=null?"Точка передана для текущего сеанса.":"Геолокация не передаётся без вашего подтверждения.");
                    if(fresh) share.setOnClickListener(v->new AlertDialog.Builder(MainActivity.this)
                        .setTitle("Передать одну точку?")
                        .setMessage("Управляющий увидит координаты, время и точность. Постоянное или фоновое отслеживание не включается.")
                        .setNegativeButton("Не передавать",null)
                        .setPositiveButton("Поделиться",(d,w)->beginLocation(ref,requestId,requestAt)).show());
                    return;
                }
                if(join==null){status.setText("Ожидание запроса…");approve.setEnabled(false);return;}
                status.setText("Получен запрос. Убедитесь, что это доверенный человек.");approve.setEnabled(true);
                approve.setOnClickListener(v -> new AlertDialog.Builder(MainActivity.this).setTitle("Подтвердить соединение?")
                    .setMessage("Разрешить этому контроллеру временно ограничивать интернет в текущем сеансе?")
                    .setNegativeButton("Нет",null).setPositiveButton("Разрешить",(d,w) -> ref.child("controller").setValue(join).addOnSuccessListener(x -> ref.child("state").setValue("ready"))).show());
            }
            @Override public void onCancelled(DatabaseError e){status.setText("Ошибка подключения");}
        }; ref.addValueEventListener(watch);
    }
    private void controller() {
        detach();base("Управляющий телефон","Введите код с управляемого телефона и попросите владельца подтвердить соединение.");
        EditText code=field("Код из 32 символов",false);
        button("Отправить запрос",BLUE,() -> {
            String c=code.getText().toString().trim().toLowerCase(Locale.ROOT);
            if(!c.matches("[a-f0-9]{32}")){toast("Неверный формат кода");return;}
            DatabaseReference ref=Cloud.db.getReference("sessions").child(c);
            ref.child("join").setValue(Cloud.auth.getCurrentUser().getUid()).addOnCompleteListener(this,t -> {
                if(t.isSuccessful()) controls(ref);else toast("Сеанс недоступен или уже занят");
            });
        });
        button("Назад",INK,this::modes);
    }
    private void controls(DatabaseReference ref) {
        detach();base("Управление интернетом","Состояние подтверждает управляемый телефон. Если он недоступен, команда не считается выполненной.");
        TextView status=label("Ожидание подтверждения",22,INK);
        Button block=button("Отключить интернет",Color.rgb(165,44,44),()->send(ref,true));
        Button allow=button("Включить интернет",GREEN,()->send(ref,false));
        block.setEnabled(false); allow.setEnabled(false);
        TextView geoStatus=label("Местоположение не передано",18,INK);
        Button askGeo=button("Запросить местоположение",BLUE,()->requestLocation(ref));
        Button openMap=button("Открыть точку в Google Maps",GREEN,()->{});
        askGeo.setEnabled(false);openMap.setEnabled(false);
        button("Назад",INK,this::modes);
        watching=ref;watch=new ValueEventListener(){
            @Override public void onDataChange(DataSnapshot s){
                if(!s.exists()){status.setText("Сеанс завершён");block.setEnabled(false);allow.setEnabled(false);askGeo.setEnabled(false);openMap.setEnabled(false);geoStatus.setText("Местоположение больше недоступно");return;}
                String paired=s.child("controller").getValue(String.class), state=s.child("state").getValue(String.class);
                boolean ok=Cloud.auth.getCurrentUser()!=null && Cloud.auth.getCurrentUser().getUid().equals(paired);
                boolean ready=ok && ("ready".equals(state)||"blocked".equals(state));
                block.setEnabled(ready && !"blocked".equals(state)); allow.setEnabled(ready);
                askGeo.setEnabled(ready);
                DataSnapshot point=s.child("location");
                Double lat=point.child("latitude").getValue(Double.class), lon=point.child("longitude").getValue(Double.class);
                Double accuracy=point.child("accuracy").getValue(Double.class);
                Long at=point.child("at").getValue(Long.class);
                String requestId=s.child("locationRequest").child("id").getValue(String.class);
                String sharedId=point.child("requestId").getValue(String.class);
                boolean available=ready && lat!=null && lon!=null && at!=null;
                openMap.setEnabled(available);
                if(available) {
                    String time=java.text.DateFormat.getDateTimeInstance().format(new Date(at));
                    geoStatus.setText(String.format(Locale.ROOT,"Последняя переданная точка: %.5f, %.5f\n%s • точность ±%.0f м%s",lat,lon,time,accuracy==null?0:accuracy,requestId!=null&&!requestId.equals(sharedId)?" • ожидается новая точка":""));
                    String map=String.format(Locale.US,"https://www.google.com/maps/search/?api=1&query=%.6f,%.6f",lat,lon);
                    openMap.setOnClickListener(v->startActivity(new Intent(Intent.ACTION_VIEW,Uri.parse(map))));
                } else geoStatus.setText(requestId!=null?"Запрос отправлен. Владелец должен подтвердить передачу в приложении.":"Местоположение не передано");
                status.setText(!ready?"Ожидание подтверждения":("blocked".equals(state)?"Интернет заблокирован":"Интернет разрешён"));
            }
            @Override public void onCancelled(DatabaseError e){status.setText("Нет связи");block.setEnabled(false);allow.setEnabled(false);askGeo.setEnabled(false);openMap.setEnabled(false);geoStatus.setText("Нет связи");}
        };ref.addValueEventListener(watch);
    }
    private void send(DatabaseReference ref,boolean block){
        Map<String,Object> cmd=new HashMap<>(); cmd.put("id",UUID.randomUUID().toString()); cmd.put("block",block);cmd.put("at",ServerValue.TIMESTAMP);
        ref.child("command").setValue(cmd).addOnCompleteListener(this,t->toast(t.isSuccessful()?"Команда отправлена; ожидание подтверждения":"Не удалось передать команду"));
    }
    private void requestLocation(DatabaseReference ref) {
        Map<String,Object> req=new HashMap<>();req.put("id",UUID.randomUUID().toString());req.put("at",ServerValue.TIMESTAMP);
        ref.child("locationRequest").setValue(req).addOnCompleteListener(this,t->toast(t.isSuccessful()?"Запрос отправлен. Ожидайте явного согласия.":"Не удалось отправить запрос"));
    }
    private boolean hasLocationPermission() {
        return checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)==PackageManager.PERMISSION_GRANTED ||
          checkSelfPermission(Manifest.permission.ACCESS_COARSE_LOCATION)==PackageManager.PERMISSION_GRANTED;
    }
    private void beginLocation(DatabaseReference ref,String id,long at) {
        cancelLocation();
        geoRef=ref;geoRequestId=id;geoRequestAt=at;
        if(!hasLocationPermission()) {
            waitingLocationPermission=true;
            requestPermissions(new String[]{Manifest.permission.ACCESS_FINE_LOCATION,Manifest.permission.ACCESS_COARSE_LOCATION},LOCATION);
        } else captureLocation();
    }
    private void captureLocation() {
        if(!visible || !ControlService.active || geoRef==null || geoRequestId==null ||
            !hasLocationPermission() || System.currentTimeMillis()-geoRequestAt>120000) {
            cancelLocation();toast("Запрос истёк или сеанс неактивен");return;
        }
        locationManager=getSystemService(LocationManager.class);
        locationListener=new LocationListener() {
            @Override public void onLocationChanged(Location location) {
                if(geoRef==null || geoRequestId==null || !visible || !ControlService.active ||
                   System.currentTimeMillis()-geoRequestAt>120000 ||
                   SystemClock.elapsedRealtimeNanos()-location.getElapsedRealtimeNanos()>30_000_000_000L) return;
                DatabaseReference ref=geoRef; String id=geoRequestId;
                cancelLocation();
                Map<String,Object> point=new HashMap<>();
                point.put("requestId",id);point.put("latitude",location.getLatitude());point.put("longitude",location.getLongitude());
                point.put("accuracy",location.hasAccuracy()?Math.min(location.getAccuracy(),100000f):100000f);point.put("at",ServerValue.TIMESTAMP);
                ref.child("location").setValue(point).addOnCompleteListener(MainActivity.this,t->toast(t.isSuccessful()?"Одна точка передана":"Не удалось передать точку"));
            }
            @Override public void onProviderEnabled(String provider) {}
            @Override public void onProviderDisabled(String provider) {}
            @Override public void onStatusChanged(String p,int status,Bundle extras) {}
        };
        boolean registered=false;
        for(String provider:new String[]{LocationManager.NETWORK_PROVIDER,LocationManager.GPS_PROVIDER}) {
            try {
                if(locationManager!=null && locationManager.isProviderEnabled(provider)) {
                    locationManager.requestLocationUpdates(provider,1000L,0f,locationListener,Looper.getMainLooper());
                    registered=true;
                }
            } catch(SecurityException|IllegalArgumentException ignored) {}
        }
        if(!registered){cancelLocation();toast("Геолокация отключена или недоступна");return;}
        toast("Определяем одну текущую точку…");
        geoHandler.postDelayed(()->{cancelLocation();toast("Не удалось определить точку за 20 секунд");},20000);
    }
    private void cancelLocation(){
        geoHandler.removeCallbacksAndMessages(null);
        if(locationManager!=null && locationListener!=null) {
            try{locationManager.removeUpdates(locationListener);}catch(Exception ignored){}
        }
        locationListener=null;locationManager=null;geoRef=null;geoRequestId=null;waitingLocationPermission=false;
    }
    @Override protected void onResume(){super.onResume();visible=true;if(geoRef!=null && geoRequestId!=null && !waitingLocationPermission && locationListener==null && hasLocationPermission())captureLocation();}
    @Override protected void onPause(){visible=false;if(!waitingLocationPermission)cancelLocation();super.onPause();}
    @Override public void onBackPressed(){unlocked=false;home();}
    @Override protected void onDestroy(){cancelLocation();detach();super.onDestroy();}
}
