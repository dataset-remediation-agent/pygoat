from django.contrib.auth.models import User
from django.test import TestCase, override_settings

from .models import FAANG, tickits

# The production storage needs `collectstatic` to have run; the tests render without it.
PLAIN_STATIC = override_settings(
    STATICFILES_STORAGE="django.contrib.staticfiles.storage.StaticFilesStorage")


@PLAIN_STATIC
class PagesNeedLogin(TestCase):
    def test_anonymous_visitor_is_sent_to_the_login_page(self):
        for path in ("/", "/xss", "/sql"):
            response = self.client.get(path)
            self.assertRedirects(response, "/login/", fetch_redirect_response=False)

    def test_logged_in_user_sees_the_home_page(self):
        self.client.force_login(User.objects.create_user("dana", password="s3cret-pass"))
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "introduction/home.html")


@PLAIN_STATIC
class Registration(TestCase):
    def test_registration_creates_the_user_and_returns_to_the_home_page(self):
        response = self.client.post("/register", {
            "username": "dana", "email": "dana@example.com",
            "password1": "s3cret-pass-1", "password2": "s3cret-pass-1"})
        self.assertRedirects(response, "/", fetch_redirect_response=False)
        self.assertTrue(User.objects.filter(username="dana").exists())

    def test_registration_with_two_different_passwords_creates_nobody(self):
        self.client.post("/register", {
            "username": "dana", "email": "dana@example.com",
            "password1": "s3cret-pass-1", "password2": "another-pass-2"})
        self.assertFalse(User.objects.filter(username="dana").exists())


class Models(TestCase):
    def test_names_shown_in_the_admin(self):
        user = User.objects.create_user("dana")
        self.assertEqual(str(FAANG.objects.create(company="Meta")), "Meta")
        self.assertEqual(str(tickits.objects.create(user=user, tickit="T-1")), "T-1 dana")
