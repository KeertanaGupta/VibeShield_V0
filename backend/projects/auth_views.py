"""Session authentication API (Feature 2, D-006).

The browser talks to Django through the Next.js proxy (same origin), so Django's session cookie
and CSRF protection work unchanged. Login and signup enforce CSRF explicitly and are throttled.
"""

from django.contrib.auth import authenticate, login, logout, password_validation
from django.core.exceptions import ValidationError as DjangoValidationError
from django.middleware.csrf import get_token
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_protect, ensure_csrf_cookie
from rest_framework import serializers, status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView

from projects.models import User


class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ["id", "username", "email", "github_username"]


class SignupSerializer(serializers.Serializer):
    username = serializers.RegexField(r"^[\w.@+-]{3,150}$")
    email = serializers.EmailField(required=False, allow_blank=True)
    password = serializers.CharField(write_only=True, min_length=8, max_length=128)
    github_username = serializers.RegexField(
        r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$", required=False, allow_blank=True
    )

    def validate_username(self, value):
        if User.objects.filter(username__iexact=value).exists():
            raise serializers.ValidationError("This username is taken.")
        return value

    def validate(self, attrs):
        candidate = User(username=attrs["username"], email=attrs.get("email", ""))
        try:
            password_validation.validate_password(attrs["password"], candidate)
        except DjangoValidationError as exc:
            raise serializers.ValidationError({"password": list(exc.messages)}) from exc
        return attrs


class LoginSerializer(serializers.Serializer):
    username = serializers.CharField(max_length=150)
    password = serializers.CharField(write_only=True, max_length=128)


@method_decorator(ensure_csrf_cookie, name="dispatch")
class CsrfView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request):
        return Response({"csrfToken": get_token(request)})


@method_decorator(csrf_protect, name="dispatch")
class SignupView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "auth"

    def post(self, request):
        serializer = SignupSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        user = User.objects.create_user(
            username=data["username"],
            email=data.get("email", ""),
            password=data["password"],
            github_username=data.get("github_username", ""),
        )
        login(request, user)
        return Response(UserSerializer(user).data, status=status.HTTP_201_CREATED)


@method_decorator(csrf_protect, name="dispatch")
class LoginView(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "auth"

    def post(self, request):
        serializer = LoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        # Usernames are unique case-insensitively (signup), so login ignores case too.
        typed = serializer.validated_data["username"]
        match = User.objects.filter(username__iexact=typed).first()
        user = authenticate(
            request,
            username=match.username if match else typed,
            password=serializer.validated_data["password"],
        )
        if user is None:
            return Response(
                {"detail": "Invalid username or password."}, status=status.HTTP_400_BAD_REQUEST
            )
        login(request, user)
        return Response(UserSerializer(user).data)


class LogoutView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        logout(request)
        return Response(status=status.HTTP_204_NO_CONTENT)


class MeView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response(UserSerializer(request.user).data)

    def patch(self, request):
        serializer = ProfileSerializer(request.user, data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        serializer.save()
        return Response(UserSerializer(request.user).data)


class ProfileSerializer(serializers.ModelSerializer):
    """Fields a user may change about themselves."""

    github_username = serializers.RegexField(
        r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$", required=False, allow_blank=True
    )

    class Meta:
        model = User
        fields = ["email", "github_username"]


class GitHubTokenSerializer(serializers.Serializer):
    token = serializers.CharField(max_length=300, trim_whitespace=True)


class GitHubTokenView(APIView):
    """GET status · PUT {token} save (checked with GitHub, stored encrypted) · DELETE remove.
    The token is never returned (D-051)."""

    permission_classes = [IsAuthenticated]

    def get(self, request):
        from integrations import credentials

        return Response(credentials.status(request.user))

    def put(self, request):
        from integrations import credentials

        serializer = GitHubTokenSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            data = credentials.save_token(request.user, serializer.validated_data["token"])
        except credentials.CredentialError as exc:
            return Response({"detail": str(exc)}, status=400)
        return Response(data)

    def delete(self, request):
        from integrations import credentials

        return Response(credentials.remove_token(request.user))
