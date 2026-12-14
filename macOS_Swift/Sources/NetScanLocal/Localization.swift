import Foundation
import NetScanCore

struct L10n {
    let lang: AppLanguage

    var es: Bool { lang == .es }

    var subtitle: String { es ? "Escáner nativo de red local (LAN & Wi-Fi) para macOS" : "Native macOS Local Network Scanner (LAN & Wi-Fi)" }
    var createdBy: String { es ? "Por Ormay Jimenez" : "By Ormay Jimenez" }
    var scanPorts: String { es ? "Escanear puertos" : "Scan ports" }
    var localMode: String { es ? "Modo 100% local" : "100% Local mode" }
    var localModeHelp: String { es ? "No realiza consultas externas de ISP" : "Disables external HTTPS ISP lookups" }
    var btnScan: String { es ? "Escanear" : "Scan" }
    var btnCancel: String { es ? "Cancelar" : "Cancel" }
    var btnRefresh: String { es ? "Actualizar" : "Refresh" }
    var interfacesTitle: String { es ? "Interfaces de red detectadas" : "Detected network interfaces" }
    var showVirtual: String { es ? "Mostrar virtuales (VPN / Bridge)" : "Show virtual (VPN / Bridge)" }
    var cidrLabel: String { es ? "Rango CIDR:" : "CIDR range:" }
    var cidrHint: String { es ? "Editable (máx. /22)" : "Editable (max /22)" }

    var kpiHosts: String { es ? "Dispositivos activos" : "Active devices" }
    var kpiCidr: String { es ? "Subred escaneada" : "Scanned subnet" }
    var kpiPorts: String { es ? "Puertos abiertos" : "Open ports" }
    var kpiTime: String { es ? "Tiempo" : "Duration" }
    var kpiIsp: String { es ? "Proveedor de Internet (ISP)" : "Internet Provider (ISP)" }
    var ispDetecting: String { es ? "Detectando..." : "Detecting..." }
    var ispOffline: String { es ? "Sin conexión a internet" : "No internet connection" }
    var ispPrivacy: String { es ? "Desactivado (Modo local)" : "Disabled (Local mode)" }

    var searchPlaceholder: String { es ? "Filtrar por IP, nombre, alias, MAC, fabricante, SO o puerto..." : "Filter by IP, hostname, alias, MAC, vendor, OS or port..." }
    var exportCSV: String { es ? "Exportar CSV" : "Export CSV" }
    var exportJSON: String { es ? "Exportar JSON" : "Export JSON" }

    var colIP: String { "IP" }
    var colHost: String { es ? "Nombre / Alias" : "Hostname / Alias" }
    var colType: String { es ? "Tipo / SO" : "Type / OS" }
    var colMAC: String { es ? "MAC / Fabricante" : "MAC / Vendor" }
    var colLatency: String { es ? "Latencia" : "Latency" }
    var colPorts: String { es ? "Puertos" : "Ports" }
    var colActions: String { es ? "Acciones" : "Actions" }

    var badgeNew: String { es ? "NUEVO" : "NEW" }
    var badgeSelf: String { es ? "Este Mac" : "This Mac" }
    var badgeGateway: String { "Gateway" }

    var emptyInitial: String { es ? "Pulsa \"Escanear\" para descubrir dispositivos en tu red local." : "Click \"Scan\" to discover devices on your local network." }
    var emptyFilter: String { es ? "No se encontraron dispositivos con ese filtro." : "No devices match the current filter." }

    var phaseDiscovering: String { es ? "Descubriendo dispositivos activos..." : "Discovering active devices..." }
    var phaseEnriching: String { es ? "Analizando nombres, puertos y fabricantes..." : "Analyzing hostnames, ports & vendors..." }
    var phaseCompleted: String { es ? "Escaneo completado" : "Scan completed" }
    var phaseCancelled: String { es ? "Escaneo cancelado (resultados parciales)" : "Scan cancelled (partial results)" }

    // Filter chips
    var chipAll: String { es ? "Todos" : "All" }
    var chipNew: String { es ? "Nuevos" : "New" }
    var chipPorts: String { es ? "Con puertos" : "With ports" }
    var chipApple: String { "Apple" }
    var chipWindows: String { "Windows" }
    var chipLinux: String { "Linux" }
    var chipRouter: String { "Router" }
    var chipPrinter: String { es ? "Impresoras" : "Printers" }
    var chipIoT: String { "IoT / TV" }

    // Sheets
    var deepScanTitle: String { es ? "Escaneo profundo de puertos" : "Deep Port Scan" }
    var deepScanTop65: String { es ? "Escanear Top 76 puertos" : "Scan Top 76 ports" }
    var deepScanCustomLabel: String { es ? "Puertos personalizados (ej: 22,80,8000-8010):" : "Custom ports (e.g. 22,80,8000-8010):" }
    var deepScanRunCustom: String { es ? "Escanear personalizados" : "Scan custom" }
    var deepScanNoPorts: String { es ? "No se detectaron puertos abiertos en el rango analizado." : "No open ports detected in the scanned range." }
    var aliasTitle: String { es ? "Editar alias del dispositivo" : "Edit Device Alias" }
    var aliasPlaceholder: String { es ? "Ej: TV Sala, NAS, MacBook Oficina..." : "e.g. Living Room TV, NAS, Office Mac..." }
    var btnSave: String { es ? "Guardar" : "Save" }
    var btnClear: String { es ? "Quitar alias" : "Clear alias" }
    var btnClose: String { es ? "Cerrar" : "Close" }

    var wolSent: String { es ? "Paquete Wake-on-LAN enviado a" : "Wake-on-LAN packet sent to" }
    var wolNoMac: String { es ? "Este dispositivo no tiene dirección MAC conocida." : "This device has no known MAC address." }

    var aboutTitle: String { "NetScan Local v\(NetScanConstants.appVersion) — Native Swift" }
    var aboutDesc: String {
        es
        ? "Aplicación nativa de macOS (Apple Silicon & Intel) escrita 100% en Swift y SwiftUI, sin dependencias externas ni Python. Licencia MIT de código abierto."
        : "Native macOS app (Apple Silicon & Intel) built 100% in Swift and SwiftUI, with zero external dependencies and no Python required. Open-source MIT license."
    }
    var donatePayPal: String { es ? "Apoyar con PayPal" : "Donate via PayPal" }
    var openWebsite: String { es ? "Sitio web oficial" : "Official website" }
    var openGitHub: String { es ? "Ver en GitHub" : "View on GitHub" }
}
