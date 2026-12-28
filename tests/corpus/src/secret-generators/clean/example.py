import random
import secrets

key = random.randint(0, 20)
table = {key: "item"}
sort_key = random.randint(0, 20)
code = random.choice(["x = 1", "x = 2"])
random.shuffle([1, 2, 3])
reset_token = secrets.token_hex(16)

def test_issue_ticket():
    password = random.randint(0, 20)
    return password
