using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;

using pract8_trpo.Models;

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
        private static readonly object _lockObject = new object();
        private readonly List<User> _users;
        private readonly List<RefreshToken> _refreshtokens;
        private readonly KaramovDbContext _db;
        private readonly IPasswordHasher<User> _hasher;
        private readonly IConfiguration _configuration;

        public Auth(
            KaramovDbContext db,
            IPasswordHasher<User> hasher,
            IConfiguration configuration
        )
        {
            _db = db;
            _hasher = hasher;
            _configuration = configuration;
            _refreshtokens = _db.RefreshTokens.ToList();
        }

        private string GenerateJwtToken(User user)
        {
            var claims = new[]
            {
                new Claim(ClaimTypes.Name, user.Login),
                new Claim(ClaimTypes.Role, user.Role ?? "User"),
                new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString())
            };

            var key = new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes(_configuration["Jwt:Key"]!));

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

        public record AuthRequest(string Login, string Password);
        public record RefreshRequest(string refresh_token);

        [HttpPost("register")]
        public IActionResult Register(AuthRequest request)
        {
            if (_db.Users.Any(u => u.Login == request.Login))
                return Conflict("Логин уже существует");

            var user = new User
            {
                Login = request.Login,
            };

            user.PasswordHash = _hasher.HashPassword(user, request.Password);
            if (user.Login == "admin123")
            {
                user.Role = "Admin";
            }
            else
            {
                user.Role = "User";
            }

            _db.Users.Add(user);
            _db.SaveChanges();

            return Ok("Пользователь зарегистрирован");
        }

        [HttpPost("login")]
        public IActionResult Login(AuthRequest request)
        {
            var user = _db.Users.FirstOrDefault(u => u.Login == request.Login);
            if (user == null)
                return Unauthorized("Неверный логин или пароль");

            var result = _hasher.VerifyHashedPassword(
                user, user.PasswordHash, request.Password);

            if (result == PasswordVerificationResult.Failed)
                return Unauthorized("Неверный логин или пароль");

            var token = GenerateJwtToken(user);

            var refr = GenerateAccessToken(user);

            return Ok(new 
            {
                access_token = token,
                refresh_token = refr 
            });
        }
        [HttpPost("refresh")]
        public IActionResult Refresh(RefreshRequest request)
        {
            try
            {
                var tokenBytes = Convert.FromHexString(request.refresh_token);
                var h = Convert.ToHexString(SHA256.HashData(tokenBytes));
                lock (_lockObject)
                {
                    var refresh = _refreshtokens.FirstOrDefault(r => r.TokenHash == h);
                    if (refresh == null)
                        return Unauthorized("Неверный token");

                    var token = GenerateJwtToken(refresh.User);
                    var reft = GenerateAccessToken(refresh.User);

                    _db.RefreshTokens.Remove(refresh);
                    _db.SaveChanges();

                    return Ok(new
                    {
                        access_token = token,
                        refresh_token = reft
                    });
                }
            }
            catch
            {
                return Unauthorized("Неверный token");
            }
        }

        [HttpPost("logout")]
        [Authorize]
        public IActionResult Cancel(RefreshRequest request)
        {
            foreach (var token in _db.RevokedTokens)
            {
                if (token.ExpiresAt < DateTime.UtcNow)
                    _db.RevokedTokens.Remove(token);
            }
            foreach (var token in _db.RefreshTokens)
            {
                if (token.ExpiresAt < DateTime.UtcNow)
                    _db.RefreshTokens.Remove(token);
            }
            _db.SaveChanges();
            var keyBytes = Convert.FromHexString(request.refresh_token);
            var tokenHash = Convert.ToHexString(SHA256.HashData(keyBytes));
            var refresh = _refreshtokens.FirstOrDefault(t => t.TokenHash == tokenHash);

            var user = User.Identity?.Name;

            string? userId = User.FindFirstValue(ClaimTypes.Name);

            if (refresh == null)
                return Unauthorized("Недействительный Токен");

            if (userId == null)
                return Unauthorized("Пользователь - проблема");

            if (refresh.User.Login != userId)
            {
                return Forbid();
            }
            _db.RefreshTokens.Remove(refresh);

            string? jti = User.FindFirstValue(JwtRegisteredClaimNames.Jti);

            DateTime d = DateTime.Now.AddSeconds(60);
            try
            {
                d = Convert.ToDateTime(JwtRegisteredClaimNames.Exp);

            }
            catch (Exception ex)
            {
                d = DateTime.Now.AddSeconds(60);
            }

            RevokedToken rr = new RevokedToken();

            rr.Jti = jti;
            rr.ExpiresAt = d;

            _db.RevokedTokens.Add(rr);

            _db.SaveChanges();

            return Ok();
        }

        private string GenerateAccessToken(User user)
        {
            var randomBytes = RandomNumberGenerator.GetBytes(32);

            var token_h = SHA256.Create().ComputeHash(randomBytes);

            RefreshToken r = new();
            r.Id = 0;
            r.UserId = user.Id;
            r.TokenHash = Convert.ToHexString(token_h);
            r.ExpiresAt = DateTime.UtcNow.AddDays(7);

            _db.RefreshTokens.Add(r);
            _db.SaveChanges();

            return Convert.ToHexString(randomBytes);
        }
    }
}