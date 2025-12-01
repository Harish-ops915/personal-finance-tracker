#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <map>
#include <queue>
#include <string>
#include <iomanip>
#include <ctime>
#include <algorithm>
#include <bitset>

using namespace std;

// ==================== SHA-256 Implementation ====================
// Based on implementation from GitHub (System-Glitch/SHA256)[web:1]

#define ROTRIGHT(word,bits) (((word) >> (bits)) | ((word) << (32-(bits))))
#define SSIG0(x) (ROTRIGHT(x,7) ^ ROTRIGHT(x,18) ^ ((x) >> 3))
#define SSIG1(x) (ROTRIGHT(x,17) ^ ROTRIGHT(x,19) ^ ((x) >> 10))
#define CH(x,y,z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROTRIGHT(x,2) ^ ROTRIGHT(x,13) ^ ROTRIGHT(x,22))
#define EP1(x) (ROTRIGHT(x,6) ^ ROTRIGHT(x,11) ^ ROTRIGHT(x,25))

class SHA256 {
private:
    static string show_as_hex(unsigned long input) {
        stringstream sstream;
        sstream << hex << setw(8) << setfill('0') << input;
        return sstream.str();
    }

    static vector<unsigned long> convert_to_binary(const string input) {
        vector<unsigned long> block;
        for (size_t i = 0; i < input.size(); ++i) {
            bitset<8> b(input[i]);
            block.push_back(b.to_ulong());
        }
        return block;
    }

    static vector<unsigned long> pad_to_512bits(vector<unsigned long> block) {
        int l = block.size() * 8;
        int k = 447 - l;
        
        block.push_back(0x80);
        k = k - 7;
        
        for(int i = 0; i < k / 8; i++)
            block.push_back(0x00);
        
        bitset<64> big_64bit_blob(l);
        string big_64bit_string = big_64bit_blob.to_string();
        
        bitset<8> temp_string_holder1(big_64bit_string.substr(0,8));
        block.push_back(temp_string_holder1.to_ulong());
        
        for(int i = 8; i < 64; i += 8) {
            bitset<8> temp_string_holder2(big_64bit_string.substr(i,8));
            block.push_back(temp_string_holder2.to_ulong());
        }
        return block;
    }

    static vector<unsigned long> resize_block(vector<unsigned long> input) {
        vector<unsigned long> output(16);
        for(int i = 0; i < 64; i += 4) {
            bitset<32> temp(0);
            temp = (unsigned long) input[i] << 24;
            temp |= (unsigned long) input[i + 1] << 16;
            temp |= (unsigned long) input[i + 2] << 8;
            temp |= (unsigned long) input[i + 3];
            output[i/4] = temp.to_ulong();
        }
        return output;
    }

    static string compute_hash(const vector<unsigned long> block) {
        unsigned long k[64] = {
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,
            0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
            0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,
            0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,
            0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
            0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,
            0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,
            0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
            0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
        };

        unsigned long H0 = 0x6a09e667;
        unsigned long H1 = 0xbb67ae85;
        unsigned long H2 = 0x3c6ef372;
        unsigned long H3 = 0xa54ff53a;
        unsigned long H4 = 0x510e527f;
        unsigned long H5 = 0x9b05688c;
        unsigned long H6 = 0x1f83d9ab;
        unsigned long H7 = 0x5be0cd19;

        unsigned long W[64];
        
        for(int t = 0; t <= 15; t++) {
            W[t] = block[t] & 0xFFFFFFFF;
        }
        
        for(int t = 16; t <= 63; t++) {
            W[t] = SSIG1(W[t-2]) + W[t-7] + SSIG0(W[t-15]) + W[t-16];
            W[t] = W[t] & 0xFFFFFFFF;
        }

        unsigned long temp1, temp2;
        unsigned long a = H0, b = H1, c = H2, d = H3;
        unsigned long e = H4, f = H5, g = H6, h = H7;

        for(int t = 0; t < 64; t++) {
            temp1 = h + EP1(e) + CH(e,f,g) + k[t] + W[t];
            temp2 = EP0(a) + MAJ(a,b,c);
            
            h = g;
            g = f;
            f = e;
            e = (d + temp1) & 0xFFFFFFFF;
            d = c;
            c = b;
            b = a;
            a = (temp1 + temp2) & 0xFFFFFFFF;
        }

        H0 = (H0 + a) & 0xFFFFFFFF;
        H1 = (H1 + b) & 0xFFFFFFFF;
        H2 = (H2 + c) & 0xFFFFFFFF;
        H3 = (H3 + d) & 0xFFFFFFFF;
        H4 = (H4 + e) & 0xFFFFFFFF;
        H5 = (H5 + f) & 0xFFFFFFFF;
        H6 = (H6 + g) & 0xFFFFFFFF;
        H7 = (H7 + h) & 0xFFFFFFFF;

        return show_as_hex(H0) + show_as_hex(H1) + show_as_hex(H2) +
               show_as_hex(H3) + show_as_hex(H4) + show_as_hex(H5) +
               show_as_hex(H6) + show_as_hex(H7);
    }

public:
    static string hash(const string& message) {
        if(message.length() > 55) {
            throw runtime_error("Message too long for basic SHA-256 implementation");
        }
        
        vector<unsigned long> block = convert_to_binary(message);
        block = pad_to_512bits(block);
        block = resize_block(block);
        return compute_hash(block);
    }
};

// ==================== Simple XOR Encryption ====================
class Encryption {
private:
    static const unsigned char KEY = 0x5A; // Simple XOR key
    
public:
    static string encrypt(const string& data) {
        string result = data;
        for(size_t i = 0; i < result.length(); i++) {
            result[i] ^= KEY;
        }
        return result;
    }
    
    static string decrypt(const string& data) {
        return encrypt(data); // XOR is symmetric
    }
};

// ==================== Transaction Structure ====================
struct Transaction {
    int id;
    string date;
    string category;
    string description;
    double amount;
    string type; // "income" or "expense"
    
    Transaction() : id(0), amount(0.0) {}
    
    Transaction(int i, string d, string cat, string desc, double amt, string t)
        : id(i), date(d), category(cat), description(desc), amount(amt), type(t) {}
};

// ==================== Linked List Node ====================
template<typename T>
class Node {
public:
    T data;
    Node* next;
    
    Node(T val) : data(val), next(nullptr) {}
};

// ==================== Linked List for Transactions ====================
template<typename T>
class LinkedList {
private:
    Node<T>* head;
    int size;
    
public:
    LinkedList() : head(nullptr), size(0) {}
    
    ~LinkedList() {
        clear();
    }
    
    void insert(T data) {
        Node<T>* newNode = new Node<T>(data);
        if(!head) {
            head = newNode;
        } else {
            Node<T>* temp = head;
            while(temp->next) {
                temp = temp->next;
            }
            temp->next = newNode;
        }
        size++;
    }
    
    bool remove(int id) {
        if(!head) return false;
        
        if(head->data.id == id) {
            Node<T>* temp = head;
            head = head->next;
            delete temp;
            size--;
            return true;
        }
        
        Node<T>* current = head;
        while(current->next) {
            if(current->next->data.id == id) {
                Node<T>* temp = current->next;
                current->next = current->next->next;
                delete temp;
                size--;
                return true;
            }
            current = current->next;
        }
        return false;
    }
    
    Node<T>* getHead() { return head; }
    int getSize() { return size; }
    
    void clear() {
        while(head) {
            Node<T>* temp = head;
            head = head->next;
            delete temp;
        }
        size = 0;
    }
    
    vector<T> toVector() {
        vector<T> result;
        Node<T>* temp = head;
        while(temp) {
            result.push_back(temp->data);
            temp = temp->next;
        }
        return result;
    }
};

// ==================== User Structure ====================
struct User {
    string username;
    string passwordHash;
    string role; // "admin" or "user"
    
    User() {}
    User(string u, string p, string r) : username(u), passwordHash(p), role(r) {}
};

// ==================== Personal Finance Tracker ====================
class FinanceTracker {
private:
    LinkedList<Transaction> transactions;
    map<string, User> users; // username -> User
    queue<Transaction> recentTransactions; // Last 5 transactions
    User currentUser;
    bool isLoggedIn;
    int nextId;
    
    const string TRANSACTION_FILE = "transactions.csv";
    const string USER_FILE = "users.csv";
    const int MAX_RECENT = 5;
    
    // Input validation
    bool isValidAmount(const string& input) {
        if(input.empty()) return false;
        
        bool hasDecimal = false;
        for(size_t i = 0; i < input.length(); i++) {
            if(i == 0 && input[i] == '-') continue;
            if(input[i] == '.') {
                if(hasDecimal) return false;
                hasDecimal = true;
                continue;
            }
            if(!isdigit(input[i])) return false;
        }
        return true;
    }
    
    bool isValidInput(const string& input) {
        // Check for potentially malicious characters
        for(char c : input) {
            if(c == ';' || c == '|' || c == '\n' || c == '\r') {
                return false;
            }
        }
        return !input.empty();
    }
    
    string getCurrentDate() {
        time_t now = time(0);
        tm* ltm = localtime(&now);
        stringstream ss;
        ss << setfill('0') << setw(2) << ltm->tm_mday << "/"
           << setw(2) << (1 + ltm->tm_mon) << "/"
           << (1900 + ltm->tm_year);
        return ss.str();
    }
    
    void addToRecentQueue(const Transaction& trans) {
        if(recentTransactions.size() >= MAX_RECENT) {
            recentTransactions.pop();
        }
        recentTransactions.push(trans);
    }
    
public:
    FinanceTracker() : isLoggedIn(false), nextId(1) {
        loadUsers();
        loadTransactions();
    }
    
    ~FinanceTracker() {
        saveTransactions();
        saveUsers();
    }
    
    // Part 1: File Handling
    void loadUsers() {
        try {
            ifstream file(USER_FILE);
            if(!file.is_open()) {
                cout << "[INFO] No existing user file found. Creating default admin account.\n";
                // Create default admin
                users["admin"] = User("admin", SHA256::hash("admin123"), "admin");
                saveUsers();
                return;
            }
            
            string line;
            getline(file, line); // Skip header
            
            while(getline(file, line)) {
                if(line.empty()) continue;
                
                string decrypted = Encryption::decrypt(line);
                stringstream ss(decrypted);
                string username, passwordHash, role;
                
                getline(ss, username, ',');
                getline(ss, passwordHash, ',');
                getline(ss, role, ',');
                
                users[username] = User(username, passwordHash, role);
            }
            file.close();
            cout << "[SUCCESS] Users loaded successfully.\n";
        }
        catch(const exception& e) {
            cerr << "[ERROR] Failed to load users: " << e.what() << endl;
        }
    }
    
    void saveUsers() {
        try {
            ofstream file(USER_FILE);
            if(!file.is_open()) {
                throw runtime_error("Cannot open user file for writing");
            }
            
            file << "Username,PasswordHash,Role\n";
            
            for(const auto& pair : users) {
                stringstream ss;
                ss << pair.second.username << ","
                   << pair.second.passwordHash << ","
                   << pair.second.role;
                
                string encrypted = Encryption::encrypt(ss.str());
                file << encrypted << "\n";
            }
            file.close();
        }
        catch(const exception& e) {
            cerr << "[ERROR] Failed to save users: " << e.what() << endl;
        }
    }
    
    void loadTransactions() {
        try {
            ifstream file(TRANSACTION_FILE);
            if(!file.is_open()) {
                cout << "[INFO] No existing transaction file found. Starting fresh.\n";
                return;
            }
            
            string line;
            getline(file, line); // Skip header
            
            while(getline(file, line)) {
                if(line.empty()) continue;
                
                string decrypted = Encryption::decrypt(line);
                stringstream ss(decrypted);
                string idStr, date, category, description, amountStr, type;
                
                getline(ss, idStr, ',');
                getline(ss, date, ',');
                getline(ss, category, ',');
                getline(ss, description, ',');
                getline(ss, amountStr, ',');
                getline(ss, type, ',');
                
                int id = stoi(idStr);
                double amount = stod(amountStr);
                
                Transaction trans(id, date, category, description, amount, type);
                transactions.insert(trans);
                addToRecentQueue(trans);
                
                if(id >= nextId) {
                    nextId = id + 1;
                }
            }
            file.close();
            cout << "[SUCCESS] Transactions loaded successfully.\n";
        }
        catch(const exception& e) {
            cerr << "[ERROR] Failed to load transactions: " << e.what() << endl;
        }
    }
    
    void saveTransactions() {
        try {
            ofstream file(TRANSACTION_FILE);
            if(!file.is_open()) {
                throw runtime_error("Cannot open transaction file for writing");
            }
            
            file << "ID,Date,Category,Description,Amount,Type\n";
            
            Node<Transaction>* temp = transactions.getHead();
            while(temp) {
                stringstream ss;
                ss << temp->data.id << ","
                   << temp->data.date << ","
                   << temp->data.category << ","
                   << temp->data.description << ","
                   << fixed << setprecision(2) << temp->data.amount << ","
                   << temp->data.type;
                
                string encrypted = Encryption::encrypt(ss.str());
                file << encrypted << "\n";
                
                temp = temp->next;
            }
            file.close();
        }
        catch(const exception& e) {
            cerr << "[ERROR] Failed to save transactions: " << e.what() << endl;
        }
    }
    
    // Part 2: Authentication
    bool registerUser(const string& username, const string& password, const string& role) {
        if(!isValidInput(username) || !isValidInput(password)) {
            cout << "[ERROR] Invalid input detected.\n";
            return false;
        }
        
        if(users.find(username) != users.end()) {
            cout << "[ERROR] Username already exists.\n";
            return false;
        }
        
        if(password.length() < 6) {
            cout << "[ERROR] Password must be at least 6 characters long.\n";
            return false;
        }
        
        string passwordHash = SHA256::hash(password);
        users[username] = User(username, passwordHash, role);
        saveUsers();
        
        cout << "[SUCCESS] User registered successfully.\n";
        return true;
    }
    
    bool login(const string& username, const string& password) {
        if(!isValidInput(username) || !isValidInput(password)) {
            cout << "[ERROR] Invalid input detected.\n";
            return false;
        }
        
        if(users.find(username) == users.end()) {
            cout << "[ERROR] User not found.\n";
            return false;
        }
        
        string passwordHash = SHA256::hash(password);
        if(users[username].passwordHash != passwordHash) {
            cout << "[ERROR] Incorrect password.\n";
            return false;
        }
        
        currentUser = users[username];
        isLoggedIn = true;
        cout << "[SUCCESS] Login successful! Welcome, " << username << " (" << currentUser.role << ").\n";
        return true;
    }
    
    void logout() {
        if(isLoggedIn) {
            cout << "[INFO] Logging out " << currentUser.username << "...\n";
            isLoggedIn = false;
            currentUser = User();
        }
    }
    
    bool checkPermission() {
        if(!isLoggedIn) {
            cout << "[ERROR] You must be logged in to perform this action.\n";
            return false;
        }
        return true;
    }
    
    bool checkAdminPermission() {
        if(!checkPermission()) return false;
        
        if(currentUser.role != "admin") {
            cout << "[ERROR] Admin privileges required for this action.\n";
            return false;
        }
        return true;
    }
    
    // Part 3 & 4: Transaction Management with Advanced Data Structures
    void addTransaction() {
        if(!checkPermission()) return;
        
        string category, description, amountStr, type;
        
        cout << "\n=== Add New Transaction ===\n";
        cout << "Category: ";
        cin.ignore();
        getline(cin, category);
        
        if(!isValidInput(category)) {
            cout << "[ERROR] Invalid category input.\n";
            return;
        }
        
        cout << "Description: ";
        getline(cin, description);
        
        if(!isValidInput(description)) {
            cout << "[ERROR] Invalid description input.\n";
            return;
        }
        
        cout << "Amount: ";
        getline(cin, amountStr);
        
        if(!isValidAmount(amountStr)) {
            cout << "[ERROR] Invalid amount. Please enter a valid number.\n";
            return;
        }
        
        double amount = stod(amountStr);
        
        cout << "Type (income/expense): ";
        getline(cin, type);
        
        if(type != "income" && type != "expense") {
            cout << "[ERROR] Type must be either 'income' or 'expense'.\n";
            return;
        }
        
        string date = getCurrentDate();
        Transaction trans(nextId++, date, category, description, amount, type);
        
        transactions.insert(trans);
        addToRecentQueue(trans);
        saveTransactions();
        
        cout << "[SUCCESS] Transaction added successfully! (ID: " << trans.id << ")\n";
    }
    
    void viewAllTransactions() {
        if(!checkPermission()) return;
        
        cout << "\n=== All Transactions ===\n";
        cout << left << setw(5) << "ID" 
             << setw(12) << "Date" 
             << setw(15) << "Category" 
             << setw(20) << "Description" 
             << setw(10) << "Amount" 
             << setw(10) << "Type" << "\n";
        cout << string(72, '-') << "\n";
        
        Node<Transaction>* temp = transactions.getHead();
        if(!temp) {
            cout << "No transactions found.\n";
            return;
        }
        
        while(temp) {
            cout << left << setw(5) << temp->data.id
                 << setw(12) << temp->data.date
                 << setw(15) << temp->data.category
                 << setw(20) << temp->data.description
                 << setw(10) << fixed << setprecision(2) << temp->data.amount
                 << setw(10) << temp->data.type << "\n";
            temp = temp->next;
        }
    }
    
    void viewRecentTransactions() {
        if(!checkPermission()) return;
        
        cout << "\n=== Recent Transactions (Last " << MAX_RECENT << ") ===\n";
        
        if(recentTransactions.empty()) {
            cout << "No recent transactions.\n";
            return;
        }
        
        queue<Transaction> tempQueue = recentTransactions;
        cout << left << setw(5) << "ID" 
             << setw(12) << "Date" 
             << setw(15) << "Category" 
             << setw(20) << "Description" 
             << setw(10) << "Amount" 
             << setw(10) << "Type" << "\n";
        cout << string(72, '-') << "\n";
        
        while(!tempQueue.empty()) {
            Transaction t = tempQueue.front();
            tempQueue.pop();
            cout << left << setw(5) << t.id
                 << setw(12) << t.date
                 << setw(15) << t.category
                 << setw(20) << t.description
                 << setw(10) << fixed << setprecision(2) << t.amount
                 << setw(10) << t.type << "\n";
        }
    }
    
    void deleteTransaction() {
        if(!checkAdminPermission()) return;
        
        cout << "\nEnter Transaction ID to delete: ";
        string idStr;
        cin >> idStr;
        
        if(!isValidAmount(idStr)) {
            cout << "[ERROR] Invalid ID.\n";
            return;
        }
        
        int id = stoi(idStr);
        
        if(transactions.remove(id)) {
            saveTransactions();
            cout << "[SUCCESS] Transaction deleted successfully.\n";
        } else {
            cout << "[ERROR] Transaction with ID " << id << " not found.\n";
        }
    }
    
    void calculateBalance() {
        if(!checkPermission()) return;
        
        double totalIncome = 0.0;
        double totalExpense = 0.0;
        
        Node<Transaction>* temp = transactions.getHead();
        while(temp) {
            if(temp->data.type == "income") {
                totalIncome += temp->data.amount;
            } else {
                totalExpense += temp->data.amount;
            }
            temp = temp->next;
        }
        
        double balance = totalIncome - totalExpense;
        
        cout << "\n=== Financial Summary ===\n";
        cout << "Total Income:  $" << fixed << setprecision(2) << totalIncome << "\n";
        cout << "Total Expense: $" << fixed << setprecision(2) << totalExpense << "\n";
        cout << "Balance:       $" << fixed << setprecision(2) << balance << "\n";
    }
    
    void displayMenu() {
        cout << "\n╔════════════════════════════════════╗\n";
        cout << "║  PERSONAL FINANCE TRACKER v2.0    ║\n";
        cout << "╚════════════════════════════════════╝\n";
        
        if(!isLoggedIn) {
            cout << "1. Login\n";
            cout << "2. Register New User\n";
            cout << "3. Exit\n";
        } else {
            cout << "Logged in as: " << currentUser.username << " (" << currentUser.role << ")\n";
            cout << "--------------------------------\n";
            cout << "1. Add Transaction\n";
            cout << "2. View All Transactions\n";
            cout << "3. View Recent Transactions\n";
            cout << "4. Calculate Balance\n";
            cout << "5. Delete Transaction (Admin Only)\n";
            cout << "6. Logout\n";
            cout << "7. Exit\n";
        }
        cout << "\nEnter your choice: ";
    }
    
    void run() {
        cout << "\n*** Welcome to Personal Finance Tracker ***\n";
        cout << "Enhanced with Security, Encryption & Advanced Data Structures\n";
        
        int choice;
        
        while(true) {
            displayMenu();
            
            if(!(cin >> choice)) {
                cin.clear();
                cin.ignore(10000, '\n');
                cout << "[ERROR] Invalid input. Please enter a number.\n";
                continue;
            }
            
            if(!isLoggedIn) {
                switch(choice) {
                    case 1: {
                        string username, password;
                        cout << "\nUsername: ";
                        cin >> username;
                        cout << "Password: ";
                        cin >> password;
                        login(username, password);
                        break;
                    }
                    case 2: {
                        string username, password, role;
                        cout << "\nNew Username: ";
                        cin >> username;
                        cout << "New Password (min 6 chars): ";
                        cin >> password;
                        cout << "Role (admin/user): ";
                        cin >> role;
                        
                        if(role != "admin" && role != "user") {
                            cout << "[ERROR] Role must be 'admin' or 'user'.\n";
                            break;
                        }
                        registerUser(username, password, role);
                        break;
                    }
                    case 3:
                        cout << "\n[INFO] Exiting program. Goodbye!\n";
                        return;
                    default:
                        cout << "[ERROR] Invalid choice. Please try again.\n";
                }
            } else {
                switch(choice) {
                    case 1:
                        addTransaction();
                        break;
                    case 2:
                        viewAllTransactions();
                        break;
                    case 3:
                        viewRecentTransactions();
                        break;
                    case 4:
                        calculateBalance();
                        break;
                    case 5:
                        deleteTransaction();
                        break;
                    case 6:
                        logout();
                        break;
                    case 7:
                        cout << "\n[INFO] Exiting program. Goodbye!\n";
                        return;
                    default:
                        cout << "[ERROR] Invalid choice. Please try again.\n";
                }
            }
        }
    }
};

// ==================== Main Function ====================
int main() {
    try {
        FinanceTracker tracker;
        tracker.run();
    }
    catch(const exception& e) {
        cerr << "\n[FATAL ERROR] " << e.what() << endl;
        return 1;
    }
    
    return 0;
}
