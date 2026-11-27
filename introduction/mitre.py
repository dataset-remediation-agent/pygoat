from django.http import HttpResponse, HttpResponseBadRequest, JsonResponse
from django.shortcuts import render, redirect
from .views import authentication_decorator
from hashlib import sha256
from pygoat.settings import SECRET_COOKIE_KEY

import jwt
import datetime
import re
import subprocess
from .models import CSRF_user_tbl
from django.views.decorators.csrf import csrf_exempt
import os
from django.conf import settings



## Mitre top1 | CWE:787

# target zone
FLAG = "NOT_SUPPOSED_TO_BE_ACCESSED"

# target zone end


@authentication_decorator
def mitre_top1(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top1.html')

@authentication_decorator
def mitre_top2(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top2.html')

@authentication_decorator
def mitre_top3(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top3.html')
        
@authentication_decorator
def mitre_top4(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top4.html')
        
@authentication_decorator
def mitre_top5(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top5.html')
        
@authentication_decorator
def mitre_top6(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top6.html')
        
@authentication_decorator
def mitre_top7(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top7.html')
        
@authentication_decorator
def mitre_top8(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top8.html')
        
@authentication_decorator
def mitre_top9(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top9.html')
        
@authentication_decorator
def mitre_top10(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top10.html')
        
@authentication_decorator
def mitre_top11(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top11.html')
        
@authentication_decorator
def mitre_top12(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top12.html')
        
@authentication_decorator
def mitre_top13(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top13.html')
        
@authentication_decorator
def mitre_top14(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top14.html')

@authentication_decorator
def mitre_top15(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top15.html')

@authentication_decorator
def mitre_top16(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top16.html')

@authentication_decorator
def mitre_top17(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top17.html')

@authentication_decorator
def mitre_top18(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top18.html')

@authentication_decorator
def mitre_top19(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top19.html')


@authentication_decorator
def mitre_top20(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top20.html')


@authentication_decorator
def mitre_top21(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top21.html')


@authentication_decorator
def mitre_top22(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top22.html')


@authentication_decorator
def mitre_top23(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top23.html')


@authentication_decorator
def mitre_top24(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top24.html')

@authentication_decorator
def mitre_top25(request):
    if request.method == 'GET':
        return render(request, 'mitre/mitre_top25.html')

@authentication_decorator
def csrf_lab_login(request):
    if request.method == 'GET':
        return render(request, 'mitre/csrf_lab_login.html')
    elif request.method == 'POST':
        password = request.POST.get('password')
        username = request.POST.get('username')
        password = sha256(password.encode()).hexdigest()

        User = CSRF_user_tbl.objects.filter(username=username, password=password)
        if User:
            payload ={
                'username': username,
                'exp': datetime.datetime.utcnow() + datetime.timedelta(seconds=300),
                'iat': datetime.datetime.utcnow()
            }
            jwt_secret = os.environ.get('JWT_SECRET', SECRET_COOKIE_KEY)
            cookie = jwt.encode(payload, jwt_secret, algorithm='HS256')

            response = redirect("/mitre/9/lab/transaction")
            # Mark authentication cookie as secure to ensure it is only sent over HTTPS
            response.set_cookie('auth_cookiee', cookie, secure=True)

            return response
        else :
            return redirect('/mitre/9/lab/login')

@authentication_decorator
@csrf_exempt
def csrf_transfer_monei(request):
    if request.method == 'GET':
        try:
            cookie = request.COOKIES['auth_cookiee']
            jwt_secret = os.environ.get('JWT_SECRET', SECRET_COOKIE_KEY)
            payload = jwt.decode(cookie, jwt_secret, algorithms=['HS256'])

            username = payload['username']
            User = CSRF_user_tbl.objects.filter(username=username)
            if not User:
                redirect('/mitre/9/lab/login')
            return render(request, 'mitre/csrf_dashboard.html', {'balance': User[0].balance})
        except:
            return redirect('/mitre/9/lab/login')

def csrf_transfer_monei_api(request,recipent=None,amount=None):
    if request.method == "GET":
        # Support both path parameters and query parameters for backward compatibility
        if recipent is None:
            recipent = request.GET.get("recipient")
        if amount is None:
            amount = request.GET.get("amount")

        cookie = request.COOKIES.get('auth_cookiee')
        if not cookie:
            return redirect('/mitre/9/lab/login')

        jwt_secret = os.environ.get('JWT_SECRET', SECRET_COOKIE_KEY)
        try:
            payload = jwt.decode(cookie, jwt_secret, algorithms=['HS256'])
        except jwt.PyJWTError:
            return redirect('/mitre/9/lab/login')

        username = payload.get('username')
        User = CSRF_user_tbl.objects.filter(username=username)
        if not User or recipent is None or amount is None:
            return redirect('/mitre/9/lab/login')
        try:
            amount_int = int(amount)
        except (TypeError, ValueError):
            return redirect('/mitre/9/lab/transaction')

        if amount_int > 0 and amount_int <= User[0].balance:
            recipent_qs = CSRF_user_tbl.objects.filter(username=recipent)
            if recipent_qs:
                recipent_obj = recipent_qs[0]
                recipent_obj.balance = recipent_obj.balance + amount_int
                recipent_obj.save()
                User[0].balance = User[0].balance - amount_int
                User[0].save()
        return redirect('/mitre/9/lab/transaction') 
    else:
        return redirect ('/mitre/9/lab/transaction')



# @authentication_decorator
@csrf_exempt
def mitre_lab_25_api(request):
    if request.method == "POST":
        expression = request.POST.get('expression')
        # Evaluate only simple arithmetic expressions to avoid code injection
        if expression is None:
            return HttpResponseBadRequest("Missing expression")
        try:
            # Use a regular expression to ensure the expression contains only digits,
            # arithmetic operators, parentheses, and whitespace.
            if not re.fullmatch(r"[0-9+\-*/().\s]+", expression):
                return HttpResponseBadRequest("Invalid expression")
        except re.error:
            return HttpResponseBadRequest("Invalid expression")

        try:
            # Use eval with an empty global and local scope so that only literals
            # and arithmetic operators are allowed.
            result = eval(expression, {"__builtins__": None}, {})
        except Exception:
            return HttpResponseBadRequest("Error evaluating expression")

        return JsonResponse({'result': result})
    else:
        return redirect('/mitre/25/lab/')



@authentication_decorator
def mitre_lab_25(request):
    return render(request, 'mitre/mitre_lab_25.html')

@authentication_decorator
def mitre_lab_17(request):
    return render(request, 'mitre/mitre_lab_17.html')

def command_out(command):
    process = subprocess.Popen(command.split(), shell=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return process.communicate()

    

@csrf_exempt
def mitre_lab_17_api(request):
    if request.method == "POST":
        ip = request.POST.get('ip')
        command = "nmap " + ip 
        res, err = command_out(command)
        res = res.decode()
        err = err.decode()
        pattern = "STATE SERVICE.*\\n\\n"
        ports = re.findall(pattern, res,re.DOTALL)[0][14:-2].split('\n')
        return JsonResponse({'raw_res': str(res), 'raw_err': str(err), 'ports': ports})