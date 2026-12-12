using System.Linq;
using System.Threading.Tasks;
using jVision.Server.Data;
using jVision.Server.Hubs;
using jVision.Shared.Models;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;

namespace jVision.Server.Controllers
{
    // Team-wide key/value knobs (currently just "TeamName"). Unauthenticated
    // to match BoxController/DownloadController — CPTC environment is trusted.
    [Route("settings")]
    [ApiController]
    public class SettingsController : ControllerBase
    {
        private readonly JvisionServerDBContext _context;
        private readonly IHubContext<BoxHub, IBoxClient> _hubContext;

        public SettingsController(JvisionServerDBContext context,
                                  IHubContext<BoxHub, IBoxClient> hubContext)
        {
            _context = context;
            _hubContext = hubContext;
        }

        [HttpGet("{key}")]
        public async Task<ActionResult<Setting>> Get(string key)
        {
            var row = await _context.Setting.FirstOrDefaultAsync(s => s.Key == key);
            if (row == null) return new Setting { Key = key, Value = null };
            return row;
        }

        public class PutBody { public string Value { get; set; } }

        [HttpPut("{key}")]
        public async Task<IActionResult> Put(string key, [FromBody] PutBody body)
        {
            var value = (body?.Value ?? "").Trim();
            var row = await _context.Setting.FirstOrDefaultAsync(s => s.Key == key);
            if (row == null)
            {
                _context.Setting.Add(new Setting { Key = key, Value = value });
            }
            else
            {
                row.Value = value;
            }
            await _context.SaveChangesAsync();
            await _hubContext.Clients.All.SettingsChanged();
            return NoContent();
        }
    }
}
