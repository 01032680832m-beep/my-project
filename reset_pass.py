import sqlite3
from werkzeug.security import generate_password_hash

# حط هنا كلمة المرور الجديدة اللي انت عايزها
new_password = "admin123"
hashed_pw = generate_password_hash(new_password)

conn = sqlite3.connect("firewall.db")
cursor = conn.cursor()

# تحديث كلمة المرور لليوزر mostafa أو إضافته لو مش موجود
cursor.execute("SELECT COUNT(*) FROM users WHERE username = \'mostafa\'")
if cursor.fetchone()[0] > 0:
    cursor.execute("UPDATE users SET password_hash = ? WHERE username = \'mostafa\'", (hashed_pw,))
    print("✅ تم تحديث كلمة مرور المستخدم \'mostafa\' بنجاح!")
else:
    cursor.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", 
                   ("mostafa", hashed_pw, "admin"))
    print("✅ تم إنشاء المستخدم \'mostafa\' بنجاح!")

conn.commit()
conn.close()
print("   Username: mostafa")
print("   Password: admin123")
