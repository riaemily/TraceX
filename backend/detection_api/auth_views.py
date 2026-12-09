from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.models import User
from django.middleware.csrf import get_token
from django.views.decorators.csrf import csrf_protect, ensure_csrf_cookie

from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import (
    AllowAny,
    IsAuthenticated,
    BasePermission,
)
from rest_framework.response import Response

from .models import UserProfile
from .serializers import LoginSerializer, UserSerializer


# ============================================================
# USER ROLE
# ============================================================

def get_user_role(user):
    """
    Return the TraceX role for a user.

    Django superusers are always treated as ADMIN.
    """

    if user.is_superuser:
        return "ADMIN"

    try:
        return user.profile.role

    except UserProfile.DoesNotExist:

        profile = UserProfile.objects.create(
            user=user,
            role="RESEARCHER",
        )

        return profile.role


# ============================================================
# ADMIN PERMISSION
# ============================================================

class IsTraceXAdmin(BasePermission):

    message = "Administrator access is required."

    def has_permission(self, request, view):

        if (
            not request.user
            or not request.user.is_authenticated
        ):
            return False

        return (
            get_user_role(request.user)
            == "ADMIN"
        )


# ============================================================
# ADMIN OR ANALYST PERMISSION
# ============================================================

class IsTraceXAdminOrAnalyst(BasePermission):

    message = (
        "Administrator or Analyst access is required."
    )

    def has_permission(self, request, view):

        if (
            not request.user
            or not request.user.is_authenticated
        ):
            return False

        role = get_user_role(request.user)

        return role in [
            "ADMIN",
            "ANALYST",
        ]


# ============================================================
# INVESTIGATOR PERMISSION
# ============================================================

class IsTraceXInvestigator(BasePermission):

    message = (
        "TraceX investigation access is required."
    )

    def has_permission(self, request, view):

        if (
            not request.user
            or not request.user.is_authenticated
        ):
            return False

        role = get_user_role(request.user)

        return role in [
            "ADMIN",
            "ANALYST",
            "RESEARCHER",
        ]


# ============================================================
# CSRF COOKIE
# ============================================================

@ensure_csrf_cookie
@api_view(["GET"])
@permission_classes([AllowAny])
def csrf_cookie_view(request):

    """
    Ensure that Django creates the CSRF cookie.

    The browser stores the csrftoken cookie and sends it
    with unsafe requests such as POST, PATCH and DELETE.
    """

    get_token(request._request)

    return Response(
        {
            "message":
                "CSRF cookie ready."
        },
        status=status.HTTP_200_OK,
    )


# ============================================================
# LOGIN
# ============================================================

@csrf_protect
@api_view(["POST"])
@permission_classes([AllowAny])
def login_view(request):

    serializer = LoginSerializer(
        data=request.data
    )

    if not serializer.is_valid():

        return Response(
            {
                "error":
                    "Username and password are required."
            },
            status=status.HTTP_400_BAD_REQUEST,
        )

    username = (
        serializer.validated_data["username"]
    )

    password = (
        serializer.validated_data["password"]
    )

    # Authenticate the user using Django's
    # standard authentication system.
    user = authenticate(
        request=request._request,
        username=username,
        password=password,
    )

    if user is None:

        return Response(
            {
                "error":
                    "Invalid username or password."
            },
            status=status.HTTP_401_UNAUTHORIZED,
        )

    if not user.is_active:

        return Response(
            {
                "error":
                    "This user account is inactive."
            },
            status=status.HTTP_403_FORBIDDEN,
        )

    role = get_user_role(user)

    # --------------------------------------------------------
    # SERVER-SIDE DJANGO SESSION
    # --------------------------------------------------------
    #
    # Django creates/rotates the user's session and associates
    # the session with this authenticated user.
    #
    # The browser receives Django's sessionid cookie.
    #
    # The authentication token is NOT returned to JavaScript.
    # --------------------------------------------------------

    login(
        request._request,
        user,
    )

    # Ensure Django has generated the CSRF token.
    get_token(request._request)

    return Response(
        {
            "message":
                "Login successful.",

            "user": {
                **UserSerializer(user).data,
                "role": role,
            },
        },
        status=status.HTTP_200_OK,
    )


# ============================================================
# CURRENT USER
# ============================================================

@api_view(["GET"])
@permission_classes([IsAuthenticated])
def current_user_view(request):

    role = get_user_role(
        request.user
    )

    return Response(
        {
            "authenticated": True,

            "user": {
                **UserSerializer(
                    request.user
                ).data,

                "role": role,
            },
        },
        status=status.HTTP_200_OK,
    )


# ============================================================
# LOGOUT
# ============================================================

@csrf_protect
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def logout_view(request):

    # Destroy the Django server-side session.
    #
    # This invalidates the sessionid cookie from the
    # server's point of view.
    logout(
        request._request
    )

    return Response(
        {
            "message":
                "Logout successful."
        },
        status=status.HTTP_200_OK,
    )


# ============================================================
# ASSIGNABLE ANALYST USERS
# ============================================================

@api_view(["GET"])
@permission_classes([IsTraceXAdmin])
def assignable_users(request):

    """
    Return all active ANALYST users.

    Only ADMIN users can access this endpoint.
    """

    users = (
        User.objects
        .filter(
            is_active=True,
            profile__role="ANALYST",
        )
        .select_related("profile")
        .order_by("username")
    )

    return Response(
        {
            "users": [
                {
                    "id": user.id,
                    "username": user.username,
                    "role": user.profile.role,
                }

                for user in users
            ]
        },
        status=status.HTTP_200_OK,
    )


# ============================================================
# ASSIGNABLE ANALYST USERS - API VIEW
# ============================================================

@api_view(["GET"])
@permission_classes([IsTraceXAdmin])
def assignable_users_view(request):

    """
    Return active TraceX analyst users for case assignment.

    Only administrators can access this endpoint.
    """

    users = (
        User.objects
        .filter(
            is_active=True,
            profile__role="ANALYST",
        )
        .order_by("username")
    )

    return Response(
        {
            "users": [
                {
                    "id": user.id,
                    "username": user.username,
                    "role": user.profile.role,
                }

                for user in users
            ]
        },
        status=status.HTTP_200_OK,
    )