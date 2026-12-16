#include <WiFi.h>
#include <PubSubClient.h>
#include <SPI.h>
#include <MFRC522.h>
#include <Keypad.h>
#include <LiquidCrystal_I2C.h>
#include <ESP32Servo.h>
#include <Preferences.h>
#include <mbedtls/sha256.h>
#include <mbedtls/aes.h>

const char* WIFI_SSID="Wokwi-GUEST"; const char* WIFI_PASS="";
const char* MQTT_HOST="broker.hivemq.com"; const uint16_t MQTT_PORT=1883;
#define RFID_SS 5
#define RFID_RST 21
#define SERVO_PIN 17
#define GREEN_LED 12
#define RED_LED 2
#define BUZZER 15

const byte ROWS=4,COLS=4;
char keys[ROWS][COLS]={{'1','2','3','A'},{'4','5','6','B'},{'7','8','9','C'},{'*','0','#','D'}};
byte rowPins[ROWS]={13,14,27,26}, colPins[COLS]={33,32,25,16};
Keypad keypad=Keypad(makeKeymap(keys),rowPins,colPins,ROWS,COLS);
MFRC522 rfid(RFID_SS,RFID_RST); LiquidCrystal_I2C lcd(0x27,16,2); Servo doorServo;
WiFiClient wifiClient; PubSubClient mqtt(wifiClient); Preferences prefs;

enum Role{ROLE_NONE,ROLE_GUEST,ROLE_STAFF,ROLE_ADMIN};
struct User{const char* uid;const char* name;Role role;const char* pin;};
User users[]={{"01 02 03 04","ADMIN",ROLE_ADMIN,"2468"},{"11 22 33 44","STAFF",ROLE_STAFF,"1357"},{"55 66 77 88","GUEST",ROLE_GUEST,"1111"}};
const int USER_COUNT=sizeof(users)/sizeof(users[0]);
String pendingUID="",pendingName="",pinBuffer=""; Role pendingRole=ROLE_NONE;
unsigned long pinStarted=0,unlockUntil=0,lockoutUntil=0,lastMqtt=0,lastStatus=0;
int failedAttempts=0,totalDenied=0,totalGranted=0; bool alarmState=false;
byte aesKey[16]={0x21,0x45,0x67,0x89,0x10,0x32,0x54,0x76,0x98,0xBA,0xDC,0xFE,0x11,0x22,0x33,0x44};

String roleName(Role r){if(r==ROLE_ADMIN)return "ADMIN";if(r==ROLE_STAFF)return "STAFF";if(r==ROLE_GUEST)return "GUEST";return "NONE";}
String hashPin(String pin){byte d[32];mbedtls_sha256_context ctx;mbedtls_sha256_init(&ctx);mbedtls_sha256_starts(&ctx,0);mbedtls_sha256_update(&ctx,(const unsigned char*)pin.c_str(),pin.length());mbedtls_sha256_finish(&ctx,d);mbedtls_sha256_free(&ctx);String s;char b[3];for(int i=0;i<32;i++){sprintf(b,"%02X",d[i]);s+=b;}return s;}
void lcdShow(String a,String b){lcd.clear();lcd.setCursor(0,0);lcd.print(a.substring(0,16));lcd.setCursor(0,1);lcd.print(b.substring(0,16));}
void beep(int ms,int hz){tone(BUZZER,hz,ms);delay(ms+10);}
void lockDoor(){doorServo.write(0);digitalWrite(GREEN_LED,LOW);}
void unlockDoor(){doorServo.write(90);digitalWrite(GREEN_LED,HIGH);unlockUntil=millis()+5000;}

void secureInit(){
  bool opened=prefs.begin("slock4",false);
  Serial.print("PREFERENCES OPEN=");Serial.println(opened?"YES":"NO");
  for(int i=0;i<USER_COUNT;i++){
    String k="pin"+String(i);
    String expected=hashPin(String(users[i].pin));
    bool existed=prefs.isKey(k.c_str());
    String stored=prefs.getString(k.c_str(),"");
    size_t written=0;
    if(!existed || stored!=expected){
      written=prefs.putString(k.c_str(),expected);
      stored=prefs.getString(k.c_str(),"");
    }
    Serial.print("PIN INIT USER=");Serial.print(i);
    Serial.print(" EXISTED=");Serial.print(existed?"YES":"NO");
    Serial.print(" WRITTEN=");Serial.print(written);
    Serial.print(" STORED LEN=");Serial.print(stored.length());
    Serial.print(" DEFAULT MATCH=");Serial.println(stored==expected?"YES":"NO");
  }
  failedAttempts=prefs.getInt("failed",0);totalDenied=prefs.getInt("denied",0);totalGranted=prefs.getInt("granted",0);
  Serial.print("FAILED ATTEMPTS RESTORED=");Serial.println(failedAttempts);
}String normalizeUID(String uid){uid.toUpperCase();String clean="";for(unsigned int i=0;i<uid.length();i++){char c=uid[i];if((c>='0'&&c<='9')||(c>='A'&&c<='F'))clean+=c;}return clean;}
int findUser(String uid){String card=normalizeUID(uid);for(int i=0;i<USER_COUNT;i++)if(card==normalizeUID(String(users[i].uid)))return i;return -1;}
bool verifyPin(int i,String pin){return prefs.getString(("pin"+String(i)).c_str(),"")==hashPin(pin);}
String cardUID(MFRC522::Uid* u){String s;for(byte i=0;i<u->size;i++){if(u->uidByte[i]<16)s+="0";s+=String(u->uidByte[i],HEX);if(i<u->size-1)s+=" ";}s.toUpperCase();return s;}

String encryptEvent(String plain){
  int n=((plain.length()/16)+1)*16;byte* in=(byte*)calloc(n,1);byte* out=(byte*)calloc(n,1);if(!in||!out){if(in)free(in);if(out)free(out);return "";}
  memcpy(in,plain.c_str(),plain.length());byte pad=n-plain.length();for(int i=plain.length();i<n;i++)in[i]=pad;
  mbedtls_aes_context a;mbedtls_aes_init(&a);mbedtls_aes_setkey_enc(&a,aesKey,128);
  for(int i=0;i<n;i+=16)mbedtls_aes_crypt_ecb(&a,MBEDTLS_AES_ENCRYPT,in+i,out+i);mbedtls_aes_free(&a);
  String h;char b[3];for(int i=0;i<n;i++){sprintf(b,"%02X",out[i]);h+=b;}free(in);free(out);return h;
}
void eventLog(String type,String uid,String role,String result,String reason){
  String plain="type="+type+";uid="+uid+";role="+role+";result="+result+";reason="+reason+";ms="+String(millis());
  String enc=encryptEvent(plain);
  String payload="{\"encrypted\":\""+enc+"\",\"algorithm\":\"AES-128-ECB\",\"source\":\"Wokwi-ESP32\"}";
  bool published=mqtt.connected()&&mqtt.publish("securelock/events",payload.c_str());
  Serial.println(published?"MQTT EVENT PUBLISHED":"MQTT EVENT PUBLISH FAILED");
  Serial.println("EVENT: "+plain);Serial.println("MQTT: "+payload);
}
void wifiConnect(){
  if(WiFi.status()==WL_CONNECTED)return;
  WiFi.mode(WIFI_STA);WiFi.begin(WIFI_SSID,WIFI_PASS);
  int n=0;while(WiFi.status()!=WL_CONNECTED&&n++<80){delay(100);Serial.print(".");}
  Serial.println(WiFi.status()==WL_CONNECTED?" WiFi connected":" WiFi failed");
}
void publishStatus();
void mqttConnect(){
  if(WiFi.status()!=WL_CONNECTED||mqtt.connected()||millis()-lastMqtt<5000)return;
  lastMqtt=millis();String id="SecureLock-"+String((uint32_t)ESP.getEfuseMac(),HEX);
  if(mqtt.connect(id.c_str())){
    Serial.println("MQTT connected");
    lastStatus=0;
    publishStatus();
  }
  else Serial.println("MQTT failed rc="+String(mqtt.state()));
}
void alarmStart(String reason){
  alarmState=true;digitalWrite(RED_LED,HIGH);lockDoor();lcdShow("INTRUSION!",reason);beep(250,900);
  eventLog("INTRUSION",pendingUID,roleName(pendingRole),"DENIED",reason);
}
void alarmClear(){alarmState=false;digitalWrite(RED_LED,LOW);failedAttempts=0;prefs.putInt("failed",0);lcdShow("LOCKED","Scan RFID");}
void grant(int i){
  Serial.println("GRANT: entered grant()");
  Serial.println("GRANT: servo attached="+String(doorServo.attached()?"YES":"NO"));
  if(lockoutUntil>millis()){lcdShow("LOCKOUT ACTIVE",String((lockoutUntil-millis())/1000)+" sec");return;}
  if(alarmState&&users[i].role!=ROLE_ADMIN){eventLog("ACCESS",users[i].uid,roleName(users[i].role),"DENIED","alarm active");return;}
  totalGranted++;failedAttempts=0;prefs.putInt("granted",totalGranted);prefs.putInt("failed",0);unlockDoor();digitalWrite(RED_LED,LOW);
  lcdShow("ACCESS GRANTED",roleName(users[i].role));beep(120,1500);eventLog("ACCESS",users[i].uid,roleName(users[i].role),"GRANTED","valid RFID+PIN");
  pendingUID="";pendingRole=ROLE_NONE;pendingName="";pinBuffer="";
}
void deny(int i){
  failedAttempts++;totalDenied++;prefs.putInt("failed",failedAttempts);prefs.putInt("denied",totalDenied);
  lcdShow("ACCESS DENIED","Try again");beep(180,500);eventLog("ACCESS",users[i].uid,roleName(users[i].role),"DENIED","wrong PIN");
  if(failedAttempts>=3){lockoutUntil=millis()+30000;lcdShow("LOCKED OUT","30 seconds");eventLog("LOCKOUT",users[i].uid,roleName(users[i].role),"DENIED","3 failed attempts");}
  if(failedAttempts>=5)alarmStart("too many failures");
}
void handleKey(char key){
  Serial.print("KEY DETECTED: ");Serial.println(key);
  if(alarmState&&pendingUID==""){if(key=='A'){pendingUID="01 02 03 04";pendingRole=ROLE_ADMIN;pendingName="ADMIN";pinBuffer="";pinStarted=millis();lcdShow("ADMIN VERIFY","Enter PIN");}return;}
  if(pendingUID=="")return;
  if(millis()-pinStarted>15000){pendingUID="";pendingRole=ROLE_NONE;pendingName="";pinBuffer="";lcdShow("PIN TIMEOUT","Scan again");return;}
  if(key=='*'){pinBuffer="";lcdShow(pendingName,"PIN cleared");return;}
  if(key=='#'){int i=findUser(pendingUID);if(i>=0){bool pinOK=verifyPin(i,pinBuffer);Serial.print("PIN CHECK: user=");Serial.print(users[i].name);Serial.print(" digits=");Serial.print(pinBuffer.length());Serial.print(" result=");Serial.println(pinOK?"MATCH":"NO MATCH");if(pinOK){if(alarmState&&users[i].role==ROLE_ADMIN){alarmClear();eventLog("ALARM_CLEAR",users[i].uid,"ADMIN","GRANTED","admin verification");}else if(!alarmState)grant(i);}else if(!alarmState)deny(i);else{lcdShow("ADMIN DENIED","Alarm remains");eventLog("ALARM_CLEAR",users[i].uid,"ADMIN","DENIED","wrong admin PIN");}}pendingUID="";pendingRole=ROLE_NONE;pendingName="";pinBuffer="";return;}
  if(key>='0'&&key<='9'&&pinBuffer.length()<8){pinBuffer+=key;String stars="";for(unsigned int i=0;i<pinBuffer.length();i++)stars+="*";lcdShow(pendingName,"PIN "+stars);}
}
void checkRFID(){
  if(alarmState||lockoutUntil>millis())return;
  if(!rfid.PICC_IsNewCardPresent())return;Serial.println("RFID NEW CARD DETECTED");if(!rfid.PICC_ReadCardSerial()){Serial.println("RFID READ FAILED");return;}
  String uid=cardUID(&rfid.uid);int i=findUser(uid);
  Serial.println("RFID UID: "+uid);
  Serial.println(i>=0?("RFID MATCHED: "+String(users[i].name)):"RFID UNKNOWN UID");
  if(i<0){
    lcdShow("UNKNOWN CARD","Access denied");beep(250,400);
    totalDenied++;prefs.putInt("denied",totalDenied);
    eventLog("RFID",uid,"NONE","DENIED","unknown card");
    failedAttempts++;prefs.putInt("failed",failedAttempts);
    if(failedAttempts>=3 && lockoutUntil<=millis()){
      lockoutUntil=millis()+30000;
      eventLog("LOCKOUT",uid,"NONE","DENIED","3 or more failed attempts");
    }
    if(failedAttempts>=5)alarmStart("too many failed attempts");
  }
  else{pendingUID=uid;pendingRole=users[i].role;pendingName=users[i].name;pinBuffer="";pinStarted=millis();lcdShow(pendingName,"Enter PIN");beep(80,1800);}
  rfid.PICC_HaltA();rfid.PCD_StopCrypto1();
}
void updateLock(){
  if(unlockUntil&&millis()>=unlockUntil){unlockUntil=0;lockDoor();lcdShow("LOCKED","Scan RFID");}
  if(lockoutUntil&&millis()>=lockoutUntil){
    lockoutUntil=0;
    lcdShow("LOCKED","Scan RFID");
    eventLog("LOCKOUT","","NONE","CLEARED","timeout complete");
  }
}
void publishStatus(){
  if(!mqtt.connected())return;
  if(lastStatus!=0 && millis()-lastStatus<5000)return;
  lastStatus=millis();
  unsigned long now=millis();
  String door=(unlockUntil>now)?"UNLOCKED":"LOCKED";
  unsigned long unlockRemaining=(unlockUntil>now)?unlockUntil-now:0;
  unsigned long lockoutRemaining=(lockoutUntil>now)?lockoutUntil-now:0;
  String p="{\"online\":true,\"status\":\"online\",\"granted\":"+String(totalGranted)+",\"denied\":"+String(totalDenied)+",\"failed\":"+String(failedAttempts)+",\"alarm\":"+(alarmState?"true":"false")+",\"lockout\":"+(lockoutRemaining>0?"true":"false")+",\"door\":\""+door+"\",\"unlockRemainingMs\":"+String(unlockRemaining)+",\"lockoutRemainingMs\":"+String(lockoutRemaining)+",\"uptimeMs\":"+String(now)+"}";
  bool published=mqtt.publish("securelock/status",p.c_str());
  Serial.println(published?"MQTT STATUS PUBLISHED":"MQTT STATUS PUBLISH FAILED");
}
void setup(){
  Serial.begin(115200);pinMode(GREEN_LED,OUTPUT);pinMode(RED_LED,OUTPUT);pinMode(BUZZER,OUTPUT);
  doorServo.attach(SERVO_PIN);lockDoor();Wire.begin(4,22);lcd.init();lcd.backlight();lcdShow("SECURE SMART LOCK","Starting...");
  secureInit();SPI.begin(18,19,23,RFID_SS);rfid.PCD_Init();Serial.print("RFID VERSION: 0x");Serial.println(rfid.PCD_ReadRegister(MFRC522::VersionReg),HEX);rfid.PCD_DumpVersionToSerial();Serial.println("RFID READY");mqtt.setServer(MQTT_HOST,MQTT_PORT);mqtt.setBufferSize(512);wifiConnect();mqttConnect();
  lcdShow("LOCKED","Scan RFID");
  Serial.println("=== SECURE SMART LOCK ===");Serial.println("USERS READY: ADMIN, STAFF, GUEST");
}
void loop(){
  wifiConnect();mqttConnect();mqtt.loop();char key=keypad.getKey();if(key!=NO_KEY)handleKey(key);checkRFID();updateLock();publishStatus();delay(10);
}
