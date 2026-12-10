import getpass

def check_length(pw):
    if len(pw) >= 12:
        return 2
    elif len(pw) >= 8:
        return 1
    else:
        return 0

def has_uppercase(pw):
    return any(c.isupper() for c in pw)

def has_lowercase(pw):
    return any(c.islower() for c in pw)

def has_digit(pw):
    return any(c.isdigit() for c in pw)

def has_special_character(pw):
    special_characters = "!@#$%^&*()-+"
    return any(c in special_characters for c in pw)


def calculate_score(pw):
    score = check_length(pw)
    if has_uppercase(pw):
        score += 1
    if has_lowercase(pw):
        score += 1
    if has_digit(pw):
        score += 1
    if has_special_character(pw):
        score += 1
    return score

def evaluate_password_strength(pw):
    score = calculate_score(pw)
    if score <= 2:
        return "Weak"
    elif score <= 4:
        return "Moderate"
    else:
        return "Strong"


def give_tips(pw):
        tips = []
        if len(pw) < 12:
            tips.append("Use at least 12 characters.")
        if not has_lowercase(pw):
            tips.append("Add at least one lowercase letter.")
        if not has_uppercase(pw):
            tips.append("Add at least one uppercase letter.")
        if not has_digit(pw):
            tips.append("Add at least one digit.")
        if not has_special_character(pw):
            tips.append("Add at least one special character.")
        return tips

#Main program

def main():
    password = getpass.getpass("Enter your test password: ")
    print("Password strength:", evaluate_password_strength(password))
    print("Password Score:", calculate_score(password), "/ 6")
    tips = give_tips(password)
    if tips:
        print("Tips to improve your password:")
        for tip in tips:
         print("-", tip)
    else:
        print("You have a strong password!")

if __name__ == "__main__":
    main()







#Testing the functions
#print(check_length("PassGuard789!"))
#print(check_length("Pass12"))
#print(check_length("abc123"))
#print("Length:", check_length(password))
#print("Score:", calculate_score(password))
#print("Has uppercase:", has_uppercase(password))
#print("Has lowercase:", has_lowercase(password))
#print("Has digit:", has_digit(password))
#print("Has special character:", has_special_character(password))
#print("Password strength:", evaluate_password_strength(password))
#print("Password Score:", calculate_score(password), "/ 6")