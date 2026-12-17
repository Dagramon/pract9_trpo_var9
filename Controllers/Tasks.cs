using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using pract8_trpo.Models;

using Task = pract8_trpo.Models.Task;

namespace trpo8.Controllers
{
    [Route("api/v1/tasks")]
    [ApiController]
    [Authorize]
    public class Tasks : ControllerBase
    {
        private string CurrentLogin => User.Identity?.Name ?? string.Empty;
        private bool IsAdmin => User.IsInRole("Admin");

        public record TaskCreateRequest(string Title, string Description);
        public record TaskUpdateRequest(string Title, string Description, bool IsCompleted);
        public record TaskResponse(int Id, string Title, string Description,
                              string OwnerLogin, bool IsCompleted);

        private static TaskResponse ToResponse(Task t) =>
            new(t.Id, t.Title, t.Description ?? "", t.OwnerLogin, t.IsCompleted);

        [HttpGet]
        public IActionResult GetOwn()
        {
            using var db = new KaramovDbContext();

            var list = db.Tasks
                .Where(t => t.OwnerLogin == CurrentLogin)
                .Select(t => new TaskResponse(t.Id, t.Title, t.Description ?? "",
                                         t.OwnerLogin, t.IsCompleted))
                .ToList();
            return Ok(list);
        }

        [HttpGet("all")]
        [Authorize(Roles = "Admin")]
        public IActionResult GetAll()
        {
            using var db = new KaramovDbContext();

            var list = db.Tasks
                .Select(t => new TaskResponse(t.Id, t.Title, t.Description ?? "",
                                         t.OwnerLogin, t.IsCompleted))
                .ToList();
            return Ok(list);
        }

        [HttpGet("{id:int}")]
        public IActionResult GetById(int id)
        {
            using var db = new KaramovDbContext();

            var t = db.Tasks.FirstOrDefault(x => x.Id == id);
            if (t == null) return NotFound();
            if (!IsAdmin && t.OwnerLogin != CurrentLogin) return Forbid();
            return Ok(ToResponse(t));
        }

        [HttpPost]
        public IActionResult Create(TaskCreateRequest req)
        {
            using var db = new KaramovDbContext();

            var t = new Task
            {
                Title = req.Title,
                Description = req.Description,
                OwnerLogin = CurrentLogin,
                IsCompleted = false
            };
            db.Tasks.Add(t);
            db.SaveChanges();
            return CreatedAtAction(nameof(GetById), new { id = t.Id }, ToResponse(t));
        }

        [HttpPut("{id:int}")]
        public IActionResult Update(int id, TaskUpdateRequest req)
        {
            using var db = new KaramovDbContext();

            var t = db.Tasks.FirstOrDefault(x => x.Id == id);
            if (t == null) return NotFound();
            if (!IsAdmin && t.OwnerLogin != CurrentLogin) return Forbid();

            t.Title = req.Title;
            t.Description = req.Description;
            t.IsCompleted = req.IsCompleted;

            db.SaveChanges();
            return Ok(ToResponse(t));
        }

        [HttpDelete("{id:int}")]
        public IActionResult Delete(int id)
        {
            using var db = new KaramovDbContext();

            var t = db.Tasks.FirstOrDefault(x => x.Id == id);
            if (t == null) return NotFound();
            if (!IsAdmin && t.OwnerLogin != CurrentLogin) return Forbid();

            db.Tasks.Remove(t);
            db.SaveChanges();
            return NoContent();
        }
    }
}
