#include <WiFi.h>
#include <WebServer.h>
#include <Preferences.h>
#include <Wire.h>
#include <PCF8575.h>
#include <SPIFFS.h>
#include <ArduinoJson.h>
#include <mbedtls/sha256.h>
#include <OneWire.h>
#include <DallasTemperature.h>

#define ONE_WIRE_BUS 4
#define FAN_PIN 15
#define FAN_CHANNEL 0
#define FAN_FREQ 5000
#define FAN_RESOLUTION 8
#define VERSION_CODE 3

OneWire oneWire(ONE_WIRE_BUS);
DallasTemperature sensors(&oneWire);

bool fanState = false;
Preferences preferences;
WebServer server(80);
PCF8575 expander(0x20);

const String DEFAULT_ADMIN = "admin";
const String DEFAULT_PASS = "2222";

unsigned long restartMillis = 0;
bool restartPending = false;
unsigned long lastTempMillis = 0;

struct User { String username; String password_hash; uint16_t relay_access; bool isAdmin; };

void setupExpander() {
  Wire.begin(21, 22);
  expander.begin();
  for (uint8_t i = 0; i < 16; i++) expander.write(i, HIGH);
}

void setRelay(int id, bool on) {
  if (id < 1 || id > 16) return;
  expander.write(id - 1, on ? LOW : HIGH);
  preferences.begin("relays", false);
  preferences.putBool(String("r" + String(id)).c_str(), on);
  preferences.end();
}

void restoreRelays() {
  preferences.begin("relays", true);
  for (int i = 1; i <= 16; i++) {
    bool state = preferences.getBool(String("r" + String(i)).c_str(), false);
    expander.write(i - 1, state ? LOW : HIGH);
  }
  preferences.end();
}

String sha256(const String &input) {
  uint8_t hash[32];
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);
  mbedtls_sha256_update(&ctx, (const unsigned char*)input.c_str(), input.length());
  mbedtls_sha256_finish(&ctx, hash);
  mbedtls_sha256_free(&ctx);
  String out = "";
  for (int i = 0; i < 32; i++) { if (hash[i] < 16) out += "0"; out += String(hash[i], HEX); }
  return out;
}

String base64_decode(const String &input) {
  const char* b64chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  String result = "";
  int val=0, valb=-8;
  for (size_t i=0;i<input.length();i++) {
    char c = input[i];
    if (c == '=') break;
    const char *p = strchr(b64chars, c);
    if (p) { val = (val << 6) + (p - b64chars); valb += 6; if (valb >= 0) { result += char((val >> valb) & 0xFF); valb -= 8; } }
  }
  return result;
}

bool loadUser(const String& username, User& user) {
  if (username == DEFAULT_ADMIN) { user.username = DEFAULT_ADMIN; user.password_hash = sha256(DEFAULT_PASS); user.relay_access = 0xFFFF; user.isAdmin = true; return true; }
  preferences.begin("users", true);
  if (!preferences.isKey(username.c_str())) { preferences.end(); return false; }
  String data = preferences.getString(username.c_str());
  preferences.end();
  int sep1 = data.indexOf(',');
  int sep2 = data.indexOf(',', sep1 + 1);
  user.username = username;
  user.password_hash = data.substring(0, sep1);
  user.relay_access = strtoul(data.substring(sep1+1, sep2).c_str(), nullptr, 16);
  user.isAdmin = data.substring(sep2+1).toInt();
  return true;
}

void saveUser(const User& user) {
  if (user.username == DEFAULT_ADMIN) return;
  preferences.begin("users", false);
  String data = user.password_hash + "," + String(user.relay_access, HEX) + "," + String(user.isAdmin?1:0);
  preferences.putString(user.username.c_str(), data);
  preferences.end();
}

String getUserIndex() {
  preferences.begin("users", true);
  String idx = preferences.getString("__index__", "");
  preferences.end();
  return idx;
}

void setUserIndex(const String& idx) {
  preferences.begin("users", false);
  preferences.putString("__index__", idx);
  preferences.end();
}

bool usernameInIndex(const String& username) {
  String idx = getUserIndex();
  if (idx.length() == 0) return false;
  int start = 0;
  while (start <= idx.length()) {
    int comma = idx.indexOf(',', start);
    if (comma < 0) comma = idx.length();
    String u = idx.substring(start, comma);
    if (u == username) return true;
    start = comma + 1;
  }
  return false;
}

void addUserToIndex(const String& username) {
  if (username == DEFAULT_ADMIN) return;
  if (usernameInIndex(username)) return;
  String idx = getUserIndex();
  idx = idx.length()==0 ? username : idx + "," + username;
  setUserIndex(idx);
}

void removeUserFromIndex(const String& username) {
  String idx = getUserIndex(), out = "";
  int start = 0;
  while (start <= idx.length()) {
    int comma = idx.indexOf(',', start);
    if (comma < 0) comma = idx.length();
    String u = idx.substring(start, comma);
    if (u.length() > 0 && u != username) out += (out.length() == 0 ? "" : ",") + u;
    start = comma + 1;
  }
  setUserIndex(out);
}

String renderRelayAccessCells(uint16_t access) {
  String row = "";
  for (int i=1;i<=16;i++){
    bool on = access & (1<<(i-1));
    row += "<label style='display:inline-flex;align-items:center;gap:6px;margin:2px 4px;'>";
    row += "<input type='checkbox' name='r"+String(i)+"'"+(on?" checked":"")+">";
    row += "<span>"+String(i)+"</span></label>";
  }
  return row;
}

String renderUsersTable() {
  String html = "<div class='panel'><div class='relay-title'>مدیریت کاربران</div><div style='overflow-x:auto'><table style='width:100%;border-collapse:collapse'>";
  html += "<tr><th>نام کاربری</th><th>دسترسی رله‌ها</th><th>رمز جدید</th><th>عملیات</th></tr>";
  User au; au.username=DEFAULT_ADMIN; au.password_hash=sha256(DEFAULT_PASS); au.relay_access=0xFFFF; au.isAdmin=true;
  html += "<tr><td>"+au.username+"<span style='font-size:12px;color:#0f0;margin-right:8px'>(مدیر)</span></td><td style='opacity:.6'>"+renderRelayAccessCells(au.relay_access)+"</td><td><form method='POST' action='/change_pass'><input type='hidden' name='username' value='"+au.username+"'><input name='password' placeholder='رمز جدید' type='password'><input name='password_confirm' placeholder='تکرار رمز' type='password'><button class='btn on' type='submit'>تغییر</button></form></td><td></td></tr>";
  String idx = getUserIndex();
  int start = 0;
  while(start <= idx.length()){
    int comma = idx.indexOf(',', start); if(comma < 0) comma = idx.length();
    String uname = idx.substring(start, comma); start = comma + 1;
    if(uname.length()==0 || uname == DEFAULT_ADMIN) continue;
    User u; if(!loadUser(uname,u)) continue;
    html += "<tr><td>"+u.username+"</td><td><form method='POST' action='/update_user' style='display:flex;flex-direction:column;gap:8px'><input type='hidden' name='username' value='"+u.username+"'><div style='display:flex;flex-wrap:wrap'>"+renderRelayAccessCells(u.relay_access)+"</div><input name='password' placeholder='رمز جدید (اختیاری)' type='password'><button class='btn on' type='submit'>ذخیره</button></form></td><td><form method='POST' action='/change_pass'><input type='hidden' name='username' value='"+u.username+"'><input name='password' placeholder='رمز جدید' type='password'><input name='password_confirm' placeholder='تکرار رمز' type='password'><button class='btn on' type='submit'>تغییر</button></form></td><td style='vertical-align:top'><form method='POST' action='/delete_user' onsubmit=\"return confirm('حذف کاربر "+u.username+"؟')\"><input type='hidden' name='username' value='"+u.username+"'><button class='btn off' type='submit'>حذف</button></form></td></tr>";
  }
  html += "</table></div></div>";
  return html;
}

bool checkAuth(User& currentUser) {
  if(!server.hasHeader("Authorization")) { server.sendHeader("WWW-Authenticate","Basic realm=\"RelayControl\""); server.send(401,"text/html",""); return false; }
  String auth = server.header("Authorization"); if(!auth.startsWith("Basic ")) { server.sendHeader("WWW-Authenticate","Basic realm=\"RelayControl\""); server.send(401,"text/html",""); return false; }
  String decoded = base64_decode(auth.substring(6));
  int sep = decoded.indexOf(':'); if(sep==-1){ server.sendHeader("WWW-Authenticate","Basic realm=\"RelayControl\""); server.send(401,"text/html",""); return false; }
  String user = decoded.substring(0,sep), pass = decoded.substring(sep+1);
  User tempUser;
  if(user==DEFAULT_ADMIN && sha256(pass)==sha256(DEFAULT_PASS)){ tempUser.username=DEFAULT_ADMIN; tempUser.password_hash=sha256(DEFAULT_PASS); tempUser.relay_access=0xFFFF; tempUser.isAdmin=true; currentUser=tempUser; return true; }
  if(!loadUser(user,tempUser)){ server.sendHeader("WWW-Authenticate","Basic realm=\"RelayControl\""); server.send(401,"text/html",""); return false; }
  if(tempUser.password_hash != sha256(pass)){ server.sendHeader("WWW-Authenticate","Basic realm=\"RelayControl\""); server.send(401,"text/html",""); return false; }
  currentUser = tempUser; return true;
}

String getHtml(const User& currentUser){
  String html = "<!DOCTYPE html><html lang='fa'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'><title>برد رله پیندور (منصوری)</title>";
  html += "<link rel='stylesheet' type='text/css' href='/style.css'>";
  html += "<script>function toggleRelay(id,state){fetch('/'+state+'?id='+id)}function toggleAll(state){fetch(state=='on'?'/all_on':'/all_off')}function logout(){const rand=Math.floor(Math.random()*1000000);fetch('/logout?rand='+rand).then(()=>location.href='/')}function backupUsers(){fetch('/backup_users').then(r=>r.text()).then(txt=>{const blob=new Blob([txt],{type:'application/json'});const link=document.createElement('a');link.href=URL.createObjectURL(blob);link.download='users_backup.json';link.click();});}function restoreUsers(){const input=document.createElement('input');input.type='file';input.accept='.json';input.onchange=e=>{const file=e.target.files[0];const reader=new FileReader();reader.onload=function(){fetch('/restore_users',{method:'POST',body:this.result}).then(()=>location.reload());};reader.readAsText(file);};input.click();}</script></head><body><div style='display:flex;justify-content:space-between;align-items:center;'><h2>برد رله پیندور (منصوری)</h2><button class='btn logout' onclick='logout()'>خروج</button></div>";
  html += "<div class='relay-container'>";
  for(int i=1;i<=16;i++){ if(currentUser.isAdmin||(currentUser.relay_access&(1<<(i-1)))){ html += "<div class='relay'><div class='relay-title'>رله "+String(i)+"</div><button class='btn on' onclick=\"toggleRelay("+String(i)+",'on')\">روشن</button><button class='btn off' onclick=\"toggleRelay("+String(i)+",'off')\">خاموش</button></div>"; }}
  html += "</div>";
  html += R"rawliteral(
    <div class='panel'><div class='relay-title'>کنترل همه کانال‌ها</div><button class='btn on' onclick="toggleAll('on')">روشن همه</button><button class='btn off' onclick="toggleAll('off')">خاموش همه</button></div>
    <div class='panel'><div class='relay-title'>تنظیم وای‌فای Access Point</div><form action="/update_ap" method="POST"><input name="ssid" placeholder="SSID جدید"><br><input name="pass" placeholder="رمز جدید" type="password"><br><button class='btn on' type="submit">ذخیره و ریست</button></form></div>
    <div class='panel'><div class='relay-title'>تغییر رمز عبور</div><form action="/change_pass" method="POST"><input name="password" placeholder="رمز عبور جدید" type="password"><br><input name="password_confirm" placeholder="تکرار رمز عبور" type="password"><br><button class='btn on' type="submit">ذخیره تغییرات</button></form></div>
  )rawliteral";
  if(currentUser.isAdmin){
    html += R"rawliteral(
      <div class='panel'><div class='relay-title'>ایجاد کاربر جدید</div><form action="/create_user" method="POST"><input name="username" placeholder="نام کاربری"><br><input name="password" placeholder="رمز عبور" type="password"><br><input name="relays" placeholder="رله‌های مجاز، مثال:1,3,5"><br><button class='btn on' type="submit">ایجاد کاربر</button></form></div>
      <div class='panel'><div class='relay-title'>بکاپ / ریستور کاربران</div>
      <button class='btn on' onclick="backupUsers()">بکاپ کاربران</button>
      <button class='btn off' onclick="restoreUsers()">ریستور کاربران</button>
    )rawliteral";
    html += renderUsersTable();
  }
  html += "<div class='footer'>نسخه ۳</div></body></html>";
  return html;
}



void handleRoot(){ User u; if(!checkAuth(u)) return; server.send(200,"text/html; charset=utf-8",getHtml(u)); }
void handleStyle() { File f = SPIFFS.open("/style.css","r"); if(!f){ server.send(404,"text/css","Not Found"); return; } server.streamFile(f,"text/css"); f.close(); }
void handleRelayOn(){ User u; if(!checkAuth(u)) return; int id=server.arg("id").toInt(); if(u.isAdmin||(u.relay_access&(1<<(id-1)))) setRelay(id,true); server.send(204); }
void handleRelayOff(){ User u; if(!checkAuth(u)) return; int id=server.arg("id").toInt(); if(u.isAdmin||(u.relay_access&(1<<(id-1)))) setRelay(id,false); server.send(204); }
void handleAllOn(){ User u; if(!checkAuth(u)) return; if(u.isAdmin) for(int i=1;i<=16;i++) setRelay(i,true); server.send(204); }
void handleAllOff(){ User u; if(!checkAuth(u)) return; if(u.isAdmin) for(int i=1;i<=16;i++) setRelay(i,false); server.send(204); }
void handleLogout(){ server.sendHeader("WWW-Authenticate","Basic realm=\"RelayControl\""); server.send(401,"text/html","<p>خروج موفق</p>"); }
void scheduleRestart(){ restartMillis = millis() + 2000; restartPending = true; }
void handleUpdateAP(){ User u; if(!checkAuth(u)||!u.isAdmin) return; String ssid=server.arg("ssid"), pass=server.arg("pass"); if(ssid.length()>0 && pass.length()>=4){ preferences.begin("wifi-config", false); preferences.putString("ssid",ssid); preferences.putString("pass",pass); preferences.putBool("configured", true); preferences.end(); server.send(200,"text/html","<p>تنظیمات ذخیره شد. ESP در حال ریستارت است.</p>"); scheduleRestart(); } else server.send(400,"text/html","<p>SSID یا رمز عبور نامعتبر است</p>"); }
void handleCreateUser(){ User u; if(!checkAuth(u)||!u.isAdmin) return; String username=server.arg("username"), password=server.arg("password"), relays=server.arg("relays"); if(username.length()==0 || password.length()<4){ server.send(400,"text/html","<p>نام کاربری یا رمز عبور نامعتبر است</p>"); return; } if(username==DEFAULT_ADMIN){ server.send(400,"text/html","<p>نام کاربری مجاز نیست</p>"); return; } if(usernameInIndex(username)){ server.send(400,"text/html","<p>کاربر از قبل وجود دارد</p>"); return; } User newUser; newUser.username=username; newUser.password_hash=sha256(password); newUser.isAdmin=false; newUser.relay_access=0; int start=0; while(start<relays.length()){ int comma=relays.indexOf(',', start); if(comma==-1) comma=relays.length(); String piece=relays.substring(start, comma); piece.trim(); int r=piece.toInt(); if(r>=1 && r<=16) newUser.relay_access|=(1<<(r-1)); start=comma+1; } saveUser(newUser); addUserToIndex(username); server.send(200,"text/html","<p>کاربر ایجاد شد</p>"); }
void handleChangePass(){ User u; if(!checkAuth(u)) return; String username = server.arg("username"); String pass=server.arg("password"), pass2=server.arg("password_confirm"); if(pass.length()<4 || pass!=pass2){ server.send(400,"text/html","<p>رمز عبور نامعتبر یا مطابقت ندارد</p>"); return; } if(username==DEFAULT_ADMIN){ server.send(400,"text/html","<p>مدیر اصلی نمی‌تواند رمز خود را تغییر دهد</p>"); return; } if(!loadUser(username,u) && username != DEFAULT_ADMIN){ server.send(404,"text/html","<p>کاربر یافت نشد</p>"); return; } u.password_hash=sha256(pass); saveUser(u); server.send(200,"text/html","<p>رمز عبور تغییر یافت</p>"); }
void handleDeleteUser(){ User u; if(!checkAuth(u)||!u.isAdmin) return; String username=server.arg("username"); if(username==DEFAULT_ADMIN){ server.send(400,"text/html","<p>حذف مدیر اصلی مجاز نیست</p>"); return; } preferences.begin("users", false); if(preferences.isKey(username.c_str())) preferences.remove(username.c_str()); preferences.end(); removeUserFromIndex(username); server.send(200,"text/html","<p>کاربر حذف شد</p>"); }
void handleUpdateUser(){ User u; if(!checkAuth(u)||!u.isAdmin) return; String username=server.arg("username"); if(username.length()==0 || username==DEFAULT_ADMIN){ server.send(400,"text/html","<p>کاربر نامعتبر</p>"); return; } User target; if(!loadUser(username,target)){ server.send(404,"text/html","<p>کاربر یافت نشد</p>"); return; } uint16_t access=0; for(int i=1;i<=16;i++){ if(server.hasArg("r"+String(i))) access|=(1<<(i-1)); } String newPass=server.arg("password"); if(newPass.length()>0 && newPass.length()<4){ server.send(400,"text/html","<p>طول رمز عبور کوتاه است</p>"); return; } target.relay_access=access; if(newPass.length()>=4) target.password_hash=sha256(newPass); saveUser(target); if(!usernameInIndex(username)) addUserToIndex(username); server.send(200,"text/html","<p>تغییرات ذخیره شد</p>"); }
void handleBackupUsers(){ User u; if(!checkAuth(u)||!u.isAdmin) return; DynamicJsonDocument doc(2048); JsonArray arr = doc.to<JsonArray>(); String idx = getUserIndex(); int start=0; while(start <= idx.length()){ int comma = idx.indexOf(',',start); if(comma==-1) comma = idx.length(); String uname = idx.substring(start,comma); start=comma+1; if(uname.length()==0) continue; User target; if(!loadUser(uname,target)) continue; JsonObject obj = arr.createNestedObject(); obj["username"]=target.username; obj["password_hash"]=target.password_hash; obj["relay_access"]=target.relay_access; obj["isAdmin"]=target.isAdmin; } String output; serializeJson(doc, output); server.send(200,"application/json",output); }
void handleRestoreUsers(){ User u; if(!checkAuth(u)||!u.isAdmin) return; String body=server.arg("plain"); DynamicJsonDocument doc(4096); deserializeJson(doc, body); JsonArray arr=doc.as<JsonArray>(); for(JsonObject obj : arr){ User newUser; newUser.username = obj["username"].as<String>(); newUser.password_hash = obj["password_hash"].as<String>(); newUser.relay_access = obj["relay_access"].as<uint16_t>(); newUser.isAdmin = obj["isAdmin"].as<bool>(); saveUser(newUser); if(!usernameInIndex(newUser.username)) addUserToIndex(newUser.username); } server.send(200,"text/html","<p>بازگردانی کامل شد</p>"); }


void setup() {
  Serial.begin(115200);
  sensors.begin();
  sensors.setWaitForConversion(false);
  ledcSetup(FAN_CHANNEL, FAN_FREQ, FAN_RESOLUTION);
  ledcAttachPin(FAN_PIN, FAN_CHANNEL);
  preferences.begin("wifi-config", false);
  int savedVersion = preferences.getInt("version_code",0);
  if(savedVersion!=VERSION_CODE){ preferences.clear(); preferences.putString("ssid","mansoori-relay-manager"); preferences.putString("pass","192837519"); preferences.putBool("configured", true); preferences.putInt("version_code", VERSION_CODE); }
  preferences.end();
  if(!SPIFFS.begin(true)) Serial.println("SPIFFS mount failed");
  setupExpander();
  restoreRelays();
  WiFi.softAPdisconnect(true); WiFi.mode(WIFI_OFF); delay(300); WiFi.mode(WIFI_AP); delay(300);
  preferences.begin("wifi-config", true); String ssid=preferences.getString("ssid","mansoori-relay-manager"); String pass=preferences.getString("pass","192837519"); preferences.end();
  WiFi.softAP(ssid.c_str(), pass.c_str());
  if(!usernameInIndex(DEFAULT_ADMIN)) addUserToIndex(DEFAULT_ADMIN);

  server.on("/", HTTP_GET, handleRoot);
  server.on("/style.css", HTTP_GET, handleStyle);
  server.on("/on", HTTP_GET, handleRelayOn);
  server.on("/off", HTTP_GET, handleRelayOff);
  server.on("/all_on", HTTP_GET, handleAllOn);
  server.on("/all_off", HTTP_GET, handleAllOff);
  server.on("/logout", HTTP_GET, handleLogout);
  server.on("/update_ap", HTTP_POST, handleUpdateAP);
  server.on("/create_user", HTTP_POST, handleCreateUser);
  server.on("/change_pass", HTTP_POST, handleChangePass);
  server.on("/delete_user", HTTP_POST, handleDeleteUser);
  server.on("/update_user", HTTP_POST, handleUpdateUser);
  server.on("/backup_users", HTTP_GET, handleBackupUsers);
  server.on("/restore_users", HTTP_POST, handleRestoreUsers);

  server.begin();
}

float tempC = 0;

void loop() {
  server.handleClient();
  if (restartPending && millis() >= restartMillis) ESP.restart();
  if (millis() - lastTempMillis >= 1000) {
    lastTempMillis = millis();
    sensors.requestTemperatures();
    tempC = sensors.getTempCByIndex(0);
    Serial.print("Temperature: "); Serial.print(tempC); Serial.println(" °C");
  }
  if (tempC >= 28 && !fanState) {
    ledcWrite(FAN_CHANNEL, 255);
    fanState = true;
    Serial.println("Fan ON");
  } 
  else if (tempC <= 27 && fanState) {
    ledcWrite(FAN_CHANNEL, 0);
    fanState = false;
    Serial.println("Fan OFF");
  }
}