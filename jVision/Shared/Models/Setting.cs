using System.ComponentModel.DataAnnotations;

namespace jVision.Shared.Models
{
    // Key/value singletons for team-wide knobs that don't warrant their own
    // table (e.g. the team name printed on the topology attacker block).
    public class Setting
    {
        public int SettingId { get; set; }

        [Required]
        public string Key { get; set; }

        public string Value { get; set; }
    }
}
