import bcrypt
import zxcvbn
from colorama import init, Fore
from sqlalchemy import create_engine, Column, Integer, String
from sqlalchemy.orm import declarative_base, sessionmaker

engine = create_engine("sqlite:///passwords.db")
Base = declarative_base()
class PasswordHistory(Base):
    __tablename__ = "password_history"
    id = Column(Integer, primary_key=True)
    password_hash = Column(String)
Base.metadata.create_all(engine)
Session = sessionmaker(bind=engine)
session = Session()

init()

def analyze_password(password):
    has_upper=False
    has_lower=False
    has_digit=False
    has_symbol=False

    for ch in password:
        if ch.isupper():
            has_upper=True
        if ch.islower():
            has_lower=True
        if ch.isdigit():
            has_digit=True
        if not ch.isalnum():
            has_symbol=True
    return has_upper,has_lower,has_digit,has_symbol

def calculate_score(length,has_upper,has_lower,has_digit,has_symbol):
    score=0
    if length>=8:
        score+=1
    if has_upper:
        score+=1
    if has_lower:
        score+=1
    if has_digit:
        score+=1
    if has_symbol:
        score+=1
    return score
suggestions=[]

def display_strength(score):
    if(score<=1):
        print(Fore.RED + "\nPassword Strength: Weak")
    elif(score<=3):
        print(Fore.YELLOW + "\nPassword Strength: Medium")
    else:
        print(Fore.GREEN + "\nPassword Strength: Strong")

def display_suggestions(length,has_upper,has_lower,has_digit,has_symbol,suggestions,password):
    print("\nSuggestions to improve your password:")
    if length < 8:
        suggestions.append("Increase password length to at least 8 characters")
    if length >= 12:
        suggestions.append("Excellent password length")
    if not has_upper:
        suggestions.append("Add at least one uppercase letter")
    if not has_lower:
        suggestions.append("Add at least one lowercase letter")
    if not has_digit:
        suggestions.append("Add at least one number")
    if not has_symbol:
        suggestions.append("Add at least one special character")

    common_passwords = [
        "123456","123456789","12345678",
        "password","password123","qwerty","qwerty123",
        "abc123","admin","admin123",
        "welcome","welcome123","letmein","monkey",
        "dragon","football","baseball","master","shadow","superman",
        "batman","trustno1","iloveyou","hello","freedom","whatever",
        "login","passw0rd","starwars","zaq12wsx","000000","111111",
        "123123","654321","1q2w3e4r","qwertyuiop","asdfghjkl","root",
        "toor","guest","test","temp","default"
    ]
    if password.lower() in common_passwords:
        suggestions.append("this is a common password")

    if length>0:
        if password.count(password[0]) == len(password):
            suggestions.append("Avoid using repeated characters only")
    return suggestions

def zxcvbn_analyze(password):
    rslt=zxcvbn.zxcvbn(password)
    print("\nZXCVBN Score:", rslt["score"], "/4")

def hash(password):
    hashed_password = bcrypt.hashpw(
        password.encode(),
        bcrypt.gensalt()
    )
    print("\nHashed Password:")
    print(hashed_password.decode())
    return hashed_password

def check(password):
    reused = False
    all_passwords = session.query(PasswordHistory).all()
    for old in all_passwords:
        if bcrypt.checkpw(password.encode(),old.password_hash.encode()):
            reused = True
            break
    return reused

def store(hashed_password,reused):
    if reused:
        print("Password was already used before")
    else:
        stored_password = PasswordHistory(password_hash=hashed_password.decode())
        session.add(stored_password)
        session.commit()

def main():
    password=input("Enter password: ")
    length=len(password)
    has_upper, has_lower, has_digit, has_symbol = analyze_password(password)
    score=calculate_score(length,has_upper,has_lower,has_digit,has_symbol)
    zxcvbn_analyze(password)
    hashed_password=hash(password)
    reused=check(password)
    store(hashed_password,reused)
    display_suggestions(length,has_upper,has_lower,has_digit,has_symbol,suggestions,password)
    if len(suggestions) == 0:
        print("\nExcellent password. No major weaknesses detected.")
    else:
        print("\nSuggestions to improve your password:\n")
        for tip in suggestions:
            print("-", tip)

main()