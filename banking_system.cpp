#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <map>
#include <iomanip>
#include <cstdint>
#include <limits>
#include <ctime>
#include <thread>
#include <chrono>
#include <atomic>
#include <vector>
#include <termios.h>
#include <unistd.h>

// ═══════════════════════════════════════════════
//  CIA Triad Controls:
//  Confidentiality → SHA-256 hashing + encrypted audit log
//  Integrity       → Input validation + timestamped log
//  Availability    → Lockout protection + auto-backup
// ═══════════════════════════════════════════════

// ── Built-in SHA-256 (no OpenSSL needed) ────────
static uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }
static const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

std::string sha256(const std::string& msg) {
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                     0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    std::string data = msg;
    uint64_t bitlen = data.size() * 8;
    data += (char)0x80;
    while (data.size() % 64 != 56) data += (char)0x00;
    for (int i = 7; i >= 0; i--) data += (char)((bitlen >> (i * 8)) & 0xff);
    for (size_t i = 0; i < data.size(); i += 64) {
        uint32_t w[64];
        for (int j = 0; j < 16; j++)
            w[j] = ((uint8_t)data[i+j*4]<<24)|((uint8_t)data[i+j*4+1]<<16)|
                   ((uint8_t)data[i+j*4+2]<<8)|((uint8_t)data[i+j*4+3]);
        for (int j = 16; j < 64; j++) {
            uint32_t s0 = rotr(w[j-15],7)^rotr(w[j-15],18)^(w[j-15]>>3);
            uint32_t s1 = rotr(w[j-2],17)^rotr(w[j-2],19)^(w[j-2]>>10);
            w[j] = w[j-16]+s0+w[j-7]+s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int j = 0; j < 64; j++) {
            uint32_t S1=rotr(e,6)^rotr(e,11)^rotr(e,25), ch=(e&f)^(~e&g);
            uint32_t t1=hh+S1+ch+K[j]+w[j];
            uint32_t S0=rotr(a,2)^rotr(a,13)^rotr(a,22), maj=(a&b)^(a&c)^(b&c);
            hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+S0+maj;
        }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    }
    std::ostringstream o;
    for (int i=0;i<8;i++) o<<std::hex<<std::setw(8)<<std::setfill('0')<<h[i];
    return o.str();
}

// ── XOR + Base64 encryption for audit log ───────
const std::string XOR_KEY = "B@nkS3cur3K3y!";

std::string xorEncrypt(const std::string& data) {
    std::string out = data;
    for (size_t i = 0; i < out.size(); i++)
        out[i] ^= XOR_KEY[i % XOR_KEY.size()];
    return out;
}

static const std::string B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string base64Encode(const std::string& in) {
    std::string out; int val = 0, bits = -6;
    for (unsigned char c : in) {
        val = (val << 8) + c; bits += 8;
        while (bits >= 0) { out += B64[(val >> bits) & 0x3F]; bits -= 6; }
    }
    if (bits > -6) out += B64[((val << 8) >> (bits + 8)) & 0x3F];
    while (out.size() % 4) out += '=';
    return out;
}

std::string base64Decode(const std::string& in) {
    std::string out; std::vector<int> T(256, -1);
    for (int i = 0; i < 64; i++) T[(unsigned char)B64[i]] = i;
    int val = 0, bits = -8;
    for (unsigned char c : in) {
        if (T[c] == -1) break;
        val = (val << 6) + T[c]; bits += 6;
        if (bits >= 0) { out += (char)((val >> bits) & 0xFF); bits -= 8; }
    }
    return out;
}

std::string encryptLine(const std::string& plain) { return base64Encode(xorEncrypt(plain)); }
std::string decryptLine(const std::string& enc)   { return xorEncrypt(base64Decode(enc)); }

// ── Timestamp ────────────────────────────────────
std::string timestamp() {
    time_t now = time(nullptr);
    char buf[20];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", localtime(&now));
    return std::string(buf);
}

// ── Storage ──────────────────────────────────────
const std::string USER_FILE   = "bank_users.dat";
const std::string LOG_FILE    = "audit.log";
const std::string BACKUP_DIR  = "backups/";
const int MAX_ATTEMPTS        = 3;
const int BACKUP_INTERVAL_SEC = 35; // 35 seconds

struct Account { std::string user, hash; double balance; int failedAttempts; bool locked; };

std::map<std::string, Account> loadAccounts() {
    std::map<std::string, Account> db;
    std::ifstream f(USER_FILE); std::string line;
    while (std::getline(f, line)) {
        std::istringstream ss(line); Account a;
        std::string bal, fa, lk;
        if (std::getline(ss,a.user,':') && std::getline(ss,a.hash,':') &&
            std::getline(ss,bal,':') && std::getline(ss,fa,':') && std::getline(ss,lk)) {
            a.balance = std::stod(bal);
            a.failedAttempts = std::stoi(fa);
            a.locked = (lk == "1");
            db[a.user] = a;
        }
    }
    return db;
}

void saveAccounts(const std::map<std::string, Account>& db) {
    std::ofstream f(USER_FILE);
    for (const auto& [u,a] : db)
        f << a.user<<":"<<a.hash<<":"<<std::fixed<<std::setprecision(2)
          <<a.balance<<":"<<a.failedAttempts<<":"<<(a.locked?1:0)<<"\n";
}

// ── Audit log: readable except amount is encrypted ──
void audit(const std::string& user, const std::string& action, double amt = 0) {
    std::ofstream f(LOG_FILE, std::ios::app);
    f << "[" << timestamp() << "] [" << user << "] " << action;
    if (amt > 0) {
        std::ostringstream amtStr;
        amtStr << std::fixed << std::setprecision(2) << amt;
        f << " $" << encryptLine(amtStr.str()); // only amount is encrypted
    }
    f << "\n";
}

// ── Incremental backup thread ────────────────────
std::atomic<bool> backupRunning(true);

// tracks how many bytes we've already backed up
static long lastUserOffset = 0;
static long lastLogOffset  = 0;

void appendNewData(const std::string& srcFile, const std::string& dstFile, long& offset) {
    std::ifstream src(srcFile, std::ios::binary);
    if (!src) return;
    src.seekg(0, std::ios::end);
    long currentSize = src.tellg();
    if (currentSize <= offset) return; // nothing new

    src.seekg(offset);
    std::string newData((std::istreambuf_iterator<char>(src)),
                         std::istreambuf_iterator<char>());
    std::ofstream dst(dstFile, std::ios::app | std::ios::binary);
    dst << newData;
    offset = currentSize;
}

void backupThread() {
    system("mkdir -p backups");
    while (backupRunning) {
        std::this_thread::sleep_for(std::chrono::seconds(BACKUP_INTERVAL_SEC));
        if (!backupRunning) break;

        long prevUserOffset = lastUserOffset;
        long prevLogOffset  = lastLogOffset;

        appendNewData(USER_FILE, BACKUP_DIR + "bank_users.dat", lastUserOffset);
        appendNewData(LOG_FILE,  BACKUP_DIR + "audit.log",      lastLogOffset);

        // only notify if something actually changed
        if (lastUserOffset != prevUserOffset || lastLogOffset != prevLogOffset) {
            time_t now = time(nullptr);
            char ts[20]; strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", localtime(&now));
            std::cout << "\n[*] Incremental backup saved at " << ts << "\n";
        }
    }
}

// ── Masked password input ────────────────────────
std::string getPassword() {
    struct termios oldt, newt;
    tcgetattr(STDIN_FILENO, &oldt); newt = oldt;
    newt.c_lflag &= ~(ECHO | ICANON);
    tcsetattr(STDIN_FILENO, TCSANOW, &newt);
    std::string pass; char ch;
    while (read(STDIN_FILENO, &ch, 1) == 1 && ch != '\n') {
        if (ch == 127 || ch == '\b') {
            if (!pass.empty()) { pass.pop_back(); std::cout << "\b \b" << std::flush; }
        } else { pass += ch; std::cout << '*' << std::flush; }
    }
    std::cout << "\n";
    tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    return pass;
}

// ── Helpers ──────────────────────────────────────
double getAmount() {
    double v; std::cin >> v;
    if (std::cin.fail() || v <= 0) {
        std::cin.clear();
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        return -1;
    }
    return v;
}

// ── Register ─────────────────────────────────────
void registerAccount() {
    std::string u, p;
    std::cout << "Username: "; std::cin >> u;
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
    std::cout << "Password (min 6 chars): "; p = getPassword();
    if (p.size() < 6) { std::cout << "[!] Password too short.\n"; return; }
    auto db = loadAccounts();
    if (db.count(u)) { std::cout << "[!] Username taken.\n"; return; }
    db[u] = {u, sha256(p), 0.0, 0, false};
    saveAccounts(db);
    audit(u, "ACCOUNT_OPENED");
    std::cout << "[+] Account created. Password stored as SHA-256 hash.\n";
}

// ── Login ─────────────────────────────────────────
void loginAccount() {
    std::string u, p;
    std::cout << "Username: "; std::cin >> u;
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
    auto db = loadAccounts();
    if (!db.count(u)) { std::cout << "[-] User not found.\n"; return; }
    if (db[u].locked) { std::cout << "[!] Account locked. Contact admin.\n"; return; }

    std::cout << "Password: "; p = getPassword();
    if (db[u].hash != sha256(p)) {
        db[u].failedAttempts++;
        if (db[u].failedAttempts >= MAX_ATTEMPTS) {
            db[u].locked = true; audit(u, "ACCOUNT_LOCKED");
            std::cout << "[!] Too many failed attempts. Account locked.\n";
        } else {
            std::cout << "[-] Wrong password. Attempts left: " << (MAX_ATTEMPTS - db[u].failedAttempts) << "\n";
        }
        saveAccounts(db); return;
    }

    db[u].failedAttempts = 0; saveAccounts(db);
    audit(u, "LOGIN");

    int choice;
    do {
        db = loadAccounts();
        std::cout << "\n[" << u << "] Welcome!\n";
        std::cout << "1.Deposit  2.Withdraw  3.Transfer  4.Balance  0.Logout\nChoice: ";
        std::cin >> choice;
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

        if (choice == 1) {
            std::cout << "Amount: $"; double amt = getAmount();
            if (amt < 0) { std::cout << "[!] Invalid.\n"; continue; }
            db[u].balance += amt; saveAccounts(db); audit(u, "DEPOSIT", amt);
            std::cout << "[+] Deposited.\n";

        } else if (choice == 2) {
            std::cout << "Amount: $"; double amt = getAmount();
            if (amt < 0) { std::cout << "[!] Invalid.\n"; continue; }
            if (amt > db[u].balance) { std::cout << "[!] Insufficient funds.\n"; continue; }
            db[u].balance -= amt; saveAccounts(db); audit(u, "WITHDRAWAL", amt);
            std::cout << "[+] Withdrawn.\n";

        } else if (choice == 3) {
            std::string to; std::cout << "Recipient: "; std::cin >> to;
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            if (!db.count(to) || to == u) { std::cout << "[!] Invalid recipient.\n"; continue; }
            std::cout << "Amount: $"; double amt = getAmount();
            if (amt < 0) { std::cout << "[!] Invalid.\n"; continue; }
            if (amt > db[u].balance) { std::cout << "[!] Insufficient funds.\n"; continue; }
            db[u].balance -= amt; db[to].balance += amt; saveAccounts(db);
            audit(u,  "TRANSFER_OUT to " + to, amt);
            audit(to, "TRANSFER_IN from " + u, amt);
            std::cout << "[+] Transferred.\n";

        } else if (choice == 4) {
            std::cout << "Balance: $" << std::fixed << std::setprecision(2) << db[u].balance << "\n";
            audit(u, "BALANCE_CHECK");
        }
    } while (choice != 0);
    audit(u, "LOGOUT");
}

// ── Main ──────────────────────────────────────────
int main() {
    system("mkdir -p backups");
    // start backup thread
    std::thread bThread(backupThread);
    bThread.detach();

    std::cout << "=== SECURE BANK | SHA-256 + Encrypted Log + Auto-Backup ===\n";
    std::cout << "[*] Auto-backup every 35 secs → backups/\n";

    int c;
    do {
        std::cout << "\n1.Register  2.Login  0.Exit\nChoice: ";
        std::cin >> c;
        if (c == 1) registerAccount();
        else if (c == 2) loginAccount();
    } while (c != 0);

    backupRunning = false;
    std::cout << "Goodbye.\n";
}
