using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

using pract8_trpo.Models;

using System.Data;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;

namespace pract8_trpo.Controllers
{
    [ApiController]
    [Route("api/v1/auth")]
    public class Auth : ControllerBase
    {
        public static string JwtKey { get; set; } = string.Empty;

        private readonly IPasswordHasher<User> _hasher = new PasswordHasher<User>();

        public record AuthRequest(string Login, string Password);
        public record RefreshRequest(string refresh_token);

        private static string? HashRefreshToken(string? rawToken)
        {
            if (string.IsNullOrWhiteSpace(rawToken))
                return null;

            try
            {
                var tokenBytes = Convert.FromHexString(rawToken);
                return Convert.ToHexString(SHA256.HashData(tokenBytes));
            }
            catch
            {
                return null;
            }
        }

        private static (string RawToken, string TokenHash) CreateRefreshToken()
        {
            var randomBytes = RandomNumberGenerator.GetBytes(32);
            var rawToken = Convert.ToHexString(randomBytes);
            var tokenHash = Convert.ToHexString(SHA256.HashData(randomBytes));
            return (rawToken, tokenHash);
        }

        private static string GenerateJwtToken(User user)
        {
            var claims = new[]
            {
                new Claim(JwtRegisteredClaimNames.Sub, user.Login),
                new Claim("role", user.Role ?? "User"),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString())
            };

            var key = new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes(JwtKey));

            var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var token = new JwtSecurityToken(
                issuer: "pract8_trpo",
                audience: "pract8_client",
                claims: claims,
                expires: DateTime.UtcNow.AddSeconds(60),
                signingCredentials: credentials
            );

            return new JwtSecurityTokenHandler().WriteToken(token);
        }

        private string? GetCurrentLogin()
        {
            return User.FindFirstValue(JwtRegisteredClaimNames.Sub)
                ?? User.FindFirstValue(ClaimTypes.Name)
                ?? User.Identity?.Name;
        }

        private DateTime GetJwtExpirationUtc()
        {
            var expClaim = User.Claims.FirstOrDefault(c =>
                c.Type == JwtRegisteredClaimNames.Exp || c.Type.EndsWith("/expiration"));

            if (expClaim != null && long.TryParse(expClaim.Value, out var seconds))
                return DateTimeOffset.FromUnixTimeSeconds(seconds).UtcDateTime;

            return DateTime.UtcNow.AddSeconds(60);
        }

        [HttpPost("register")]
        public IActionResult Register(AuthRequest request)
        {
            using var db = new KaramovDbContext();

            if (db.Users.Any(u => u.Login == request.Login))
                return Conflict("Логин уже существует");

            var user = new User
            {
                Login = request.Login,
            };

            user.PasswordHash = _hasher.HashPassword(user, request.Password);
            user.Role = user.Login == "admin123" ? "Admin" : "User";

            db.Users.Add(user);
            db.SaveChanges();

            return Ok("Пользователь зарегистрирован");
        }

        [HttpPost("login")]
        public IActionResult Login(AuthRequest request)
        {
            using var db = new KaramovDbContext();

            var user = db.Users.FirstOrDefault(u => u.Login == request.Login);
            if (user == null)
                return Unauthorized("Неверный логин или пароль");

            var result = _hasher.VerifyHashedPassword(
                user, user.PasswordHash, request.Password);

            if (result == PasswordVerificationResult.Failed)
                return Unauthorized("Неверный логин или пароль");

            var accessToken = GenerateJwtToken(user);
            var (refreshToken, refreshHash) = CreateRefreshToken();

            db.RefreshTokens.Add(new RefreshToken
            {
                UserId = user.Id,
                TokenHash = refreshHash,
                ExpiresAt = DateTime.UtcNow.AddDays(7)
            });
            db.SaveChanges();

            return Ok(new
            {
                access_token = accessToken,
                refresh_token = refreshToken
            });
        }

        [HttpPost("refresh")]
        public IActionResult Refresh(RefreshRequest request)
        {
            var tokenHash = HashRefreshToken(request?.refresh_token);
            if (tokenHash == null)
                return Unauthorized("Неверный token");

            using var db = new KaramovDbContext();

            var refresh = db.RefreshTokens
                .AsNoTracking()
                .FirstOrDefault(r => r.TokenHash == tokenHash);

            if (refresh == null || refresh.ExpiresAt <= DateTime.UtcNow)
                return Unauthorized("Неверный token");

            var user = db.Users.FirstOrDefault(u => u.Id == refresh.UserId);
            if (user == null)
                return Unauthorized("Неверный token");

            using var transaction = db.Database.BeginTransaction(IsolationLevel.Serializable);

            try
            {
                var now = DateTime.UtcNow;

                var deleted = db.RefreshTokens
                    .Where(r => r.TokenHash == tokenHash && r.ExpiresAt > now)
                    .ExecuteDelete();

                if (deleted == 0)
                {
                    transaction.Rollback();
                    return Unauthorized("Неверный token");
                }

                var accessToken = GenerateJwtToken(user);
                var (newRefreshToken, newRefreshHash) = CreateRefreshToken();

                db.RefreshTokens.Add(new RefreshToken
                {
                    UserId = user.Id,
                    TokenHash = newRefreshHash,
                    ExpiresAt = DateTime.UtcNow.AddDays(7)
                });
                db.SaveChanges();

                transaction.Commit();

                return Ok(new
                {
                    access_token = accessToken,
                    refresh_token = newRefreshToken
                });
            }
            catch
            {
                transaction.Rollback();
                return Unauthorized("Неверный token");
            }
        }

        [HttpPost("logout")]
        [Authorize]
        public IActionResult Cancel(RefreshRequest request)
        {
            var currentLogin = GetCurrentLogin();
            if (string.IsNullOrEmpty(currentLogin))
                return Unauthorized("Пользователь не определен");

            var jti = User.FindFirstValue(JwtRegisteredClaimNames.Jti);
            if (string.IsNullOrEmpty(jti))
                return Unauthorized("В JWT отсутствует jti");

            var tokenHash = HashRefreshToken(request?.refresh_token);
            if (tokenHash == null)
                return Unauthorized("Недействительный токен");

            var expiresAt = GetJwtExpirationUtc();

            using var db = new KaramovDbContext();
            using var transaction = db.Database.BeginTransaction(IsolationLevel.Serializable);

            try
            {
                var now = DateTime.UtcNow;

                var expiredRevoked = db.RevokedTokens
                    .Where(r => r.ExpiresAt <= now)
                    .ToList();
                if (expiredRevoked.Count > 0)
                    db.RevokedTokens.RemoveRange(expiredRevoked);

                var refresh = db.RefreshTokens
                    .Include(r => r.User)
                    .FirstOrDefault(r => r.TokenHash == tokenHash);

                if (refresh == null || refresh.ExpiresAt <= now || refresh.User == null)
                {
                    transaction.Rollback();
                    return Unauthorized("Недействительный токен");
                }

                if (!string.Equals(refresh.User.Login, currentLogin, StringComparison.Ordinal))
                {
                    transaction.Rollback();
                    return Forbid();
                }

                db.RefreshTokens.Remove(refresh);
                db.RevokedTokens.Add(new RevokedToken
                {
                    Jti = jti,
                    ExpiresAt = expiresAt
                });
                db.SaveChanges();

                transaction.Commit();
                return NoContent();
            }
            catch
            {
                transaction.Rollback();
                return Unauthorized("Недействительный токен");
            }
        }
    }
}
