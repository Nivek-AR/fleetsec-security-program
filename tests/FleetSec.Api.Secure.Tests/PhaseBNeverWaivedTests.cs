using Xunit;

namespace FleetSec.Api.Secure.Tests;

public class PhaseBNeverWaivedTests
{
    [Fact]
    public void TemporaryBuildTestFailureCannotBeWaived()
    {
        Assert.True(false, "Temporary BG-6 build-and-test failure");
    }
}
