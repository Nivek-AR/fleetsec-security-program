using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection.Repositories;

namespace FleetSec.Api.Secure;

/// <summary>
/// Keeps framework data-protection keys in process memory only. AddAuthentication initializes the
/// key manager even when no cookie scheme is used; this repository prevents key XML files from
/// being written into the container filesystem.
/// </summary>
public sealed class InMemoryXmlRepository : IXmlRepository
{
    private readonly object _gate = new();
    private readonly List<XElement> _elements = new();

    public IReadOnlyCollection<XElement> GetAllElements()
    {
        lock (_gate)
        {
            return _elements.Select(element => new XElement(element)).ToArray();
        }
    }

    public void StoreElement(XElement element, string friendlyName)
    {
        lock (_gate)
        {
            _elements.Add(new XElement(element));
        }
    }
}
