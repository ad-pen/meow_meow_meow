using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using jVision.Shared.Models;

namespace jVision.Client.Services
{
    public interface IAuthService
    {
        Task Login(LoginRequest loginRequest);
        Task Logout();
        Task<CurrentUser> CurrentUserInfo();
    }
}
