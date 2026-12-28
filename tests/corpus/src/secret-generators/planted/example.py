import random as draws
from random import randint as pick

def issue_ticket():
    candidate = draws.randint(100000, 999999)
    reset_token = candidate
    return reset_token

def generate_otp():
    return pick(100000, 999999)
