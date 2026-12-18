package com.internetcontrol.safe;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.VpnService;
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
    private static final int VPN = 11, CONFIG = 12, NOTIFY = 13;
    private static final int BACKGROUND = Color.rgb(241,245,249), INK = Color.rgb(13,32,51), GREEN = Color.rgb(4,116,87), BLUE = Color.rgb(25,79,158);
    private LinearLayout page;
    private SharedPreferences prefs;
    private DatabaseReference watching;
    private ValueEventListener watch;
    private String localCode;
    private boolean pending;
    private boolean unlocked = false;

    @Override public void onCreate(Bundle b) {
        super.onCreate(b); prefs = getSharedPreferences("local", MODE_PRIVATE); home();
    }

    private void base(String title, String subtitle) {
        ScrollView scroll = new ScrollView(this); scroll.setFillViewport(true);
        page = new LinearLayout(this); page.setOrientation(LinearLayout.VERTICAL); page.setPadding(dp(22),dp(34),dp(22),dp(26));
        page.setBackgroundColor(BACKGROUND);
        scroll.addView(page); setContentView(scroll);
        label(title,31,INK); label(subtitle,15,Color.DKGRAY);
        button("Вернуть интернет и прекратить управление",GREEN,() -> {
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
        super.onRequestPermissionsResult(r,p,g); if(r==NOTIFY && g.length>0 && g[0]==PackageManager.PERMISSION_GRANTED) beginPermission();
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
        watching=ref; watch=new ValueEventListener(){
            @Override public void onDataChange(DataSnapshot s){
                if(!s.exists()){status.setText("Сеанс завершён");approve.setEnabled(false);return;}
                String join=s.child("join").getValue(String.class), paired=s.child("controller").getValue(String.class);
                String state=s.child("state").getValue(String.class);
                if(paired!=null){status.setText("Подключено • "+state);approve.setEnabled(false);return;}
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
        button("Назад",INK,this::modes);
        watching=ref;watch=new ValueEventListener(){
            @Override public void onDataChange(DataSnapshot s){
                if(!s.exists()){status.setText("Сеанс завершён");block.setEnabled(false);allow.setEnabled(false);return;}
                String paired=s.child("controller").getValue(String.class), state=s.child("state").getValue(String.class);
                boolean ok=Cloud.auth.getCurrentUser()!=null && Cloud.auth.getCurrentUser().getUid().equals(paired);
                boolean ready=ok && ("ready".equals(state)||"blocked".equals(state));
                block.setEnabled(ready && !"blocked".equals(state)); allow.setEnabled(ready);
                status.setText(!ready?"Ожидание подтверждения":("blocked".equals(state)?"Интернет заблокирован":"Интернет разрешён"));
            }
            @Override public void onCancelled(DatabaseError e){status.setText("Нет связи");block.setEnabled(false);allow.setEnabled(false);}
        };ref.addValueEventListener(watch);
    }
    private void send(DatabaseReference ref,boolean block){
        Map<String,Object> cmd=new HashMap<>(); cmd.put("id",UUID.randomUUID().toString()); cmd.put("block",block);cmd.put("at",ServerValue.TIMESTAMP);
        ref.child("command").setValue(cmd).addOnCompleteListener(this,t->toast(t.isSuccessful()?"Команда отправлена; ожидание подтверждения":"Не удалось передать команду"));
    }
    @Override public void onBackPressed(){unlocked=false;home();}
    @Override protected void onDestroy(){detach();super.onDestroy();}
}
