This sample demonstrates registering a ``CommonThreatEventCallback`` with the DXL fabric to receive threat events sent by any product. 

The majority of the sample code is shown below:

## Sample Code

```python
class MyThreatEventCallback(CommonThreatEventCallback):
    """
    My threat event callback
    """
    def on_threat_event(self, threat_event_dict, original_event):
        # Display the DXL topic that the event was received on
        print "Threat event on topic: " + original_event.destination_topic

        # Dump the dictionary
        print json.dumps(threat_event_dict, 
            sort_keys=True, indent=4, separators=(',', ': '))

# Create the client
with DxlClient(config) as client:

    # Connect to the fabric
    client.connect()

    # Create the Common Threat Event client
    threat_event_client = CommonThreatEventClient(client)

    # Create threat event change callback
    threat_event_callback = MyThreatEventCallback()

    # Register callbacks with client to receive threat events
    threat_event_client.add_threat_event_callback(threat_event_callback)

    # Wait forever
    print "Waiting for threat events..."
    while True:
        time.sleep(60)
```

A derived class from ``CommonThreatEventCallback`` is defined which overrides the ``on_threat_event`` method to handle threat events. When a threat event occurs this method will display the topic that the event was received on and dump the threat event details.

Once a connection is established to the DXL fabric, a ``CommonThreatEventClient`` instance is created.

An instance of the derived callback is constructed and registered with the ``add_threat_event_callback`` method to receive threat events.

## Output

When a reputation change event is received the output should appear similar to the following:

```json
Threat event on topic: /open/threat/v1/basic_sample
{
   "eventMsgType":"McAfee Common Event",
   "eventMsgVersion":"1.0",
   "event":{  
      "category":"Host intrusion buffer overflow",
      "eventDesc":"Buffer Overflow detected and blocked (GBOP)",
      "eventId":18052,
      "_receivedUTC":"2017-06-23T23:24:04.000Z",
      "threatActionTaken":"blocked",
      "threatHandled":1,
      "threatName":"ExP:Heap",
      "threatSeverity":1,
      "threatType":"Exploit Prevention",
      "uri":"",
      "analyzer":{  
         "contentVersion":"10.5.0.7380",
         "detectionMethod":"Exploit Prevention",
         "detectedUTC":"2016-12-15T22:18:34.000Z",
         "engineVersion":"",
         "hostName":"MCAFEE-EUOI3UJK",
         "id":"ENDP_AM_1020",
         "ipv4":"10.0.0.2",
         "ipv6":"0:0:0:0:0:FFFF:0A00:0002",
         "mac":"005345000002",
         "name":"McAfee Endpoint Security",
         "version":"10.5.0",
         "_contentCreationDate":"2016-11-18T22:28:12Z",
         "_ruleID":428
      },
      "entity":{  
         "groupName":null,
         "id":"4B4F273D-E7E8-4FF1-B8A4-B69690CB9619",
         "nodeTextPath":"GlobalRoot\\Directory\\Lost&Found\\SIM[KLEONARD-DE]",
         "osPlatform":"Server",
         "osType":"Windows 2000",
         "ruleName":"AnalyzerDetectionMethod",
         "sessionID":null,
         "type":"device"
      },
      "files":[  
         {  
            "name":"notepad.exe",
            "hash":{  
               "SHA-256":
                 "142E1D688EF0568370C37187FD9F2351D7DDEDA574F8BFA9B0FA4EF42DB85AA2",
               "MD5":"F2C7BB8ACC97F92E987A2D4087D021B1"
            }
         },
         {  
            "name":"DLLHOST.EXE",
            "hash":{  
               "SHA-1":"E977B87698C3E595D55827665E22FBF788DD3F9F",
               "SHA-256":
                 "61B8955CE0A2AA9D0719920B30216717B349B6FBE11C697C31CFA84F859CC1AE",
               "MD5":"A8EDB86FC2A4D6D1285E4C70384AC35A"
            }
         }
      ],
      "otherData":{  
         "apiName":"send",
         "accessRequested":"IDS_EP_AM_AP_RULE_SUBRULE_OPERATIONS_STOP",
         "attackVectorType":4,
         "bladeName":"IDS_BLADE_NAME_SPB",
         "callerModuleSigned":"False",
         "count":"3",
         "definedAt":"My Organization",
         "distinctCountOfSourceHostName":"3",
         "firstAttemptedAction":"stop",
         "listOfSourceIPV4":"10.0.0.1, 10.0.0.2, 10.0.0.3, 10.0.0.3",
         "naturalLangDescription":"IDS_NATURAL_LANG_DESC_DETECTION_APSP_3|
              AnalyzerRuleName=service rule block|TargetProcessName=aelookupsvc|
              SourceProcessName=SERVICES.EXE|SourceUserName=NT AUTHORITY\\SYSTEM",
         "responseEventType":"Threat",
         "responseRuleName":"Send Threat Event via DXL",
         "setOfSourceIPV4":"10.0.0.1, 10.0.0.2, 10.0.0.3"
      },
      "source":{  
         "hostName":"",
         "ipv4":"10.0.0.2",
         "ipv6":"0:0:0:0:0:FFFF:0A00:0002",
         "mac":"",
         "port":null,
         "processName":"",
         "url":"",
         "userName":"",
         "_processHash":"71c85477df9347fe8e7bc55768473fca",
         "_filePath":"C:\\WINDOWS\\SYSTEM32",
         "_fileSize":328704,
         "_signed":"True",
         "_signer":"C=US, S=WASHINGTON, L=REDMOND, O=MICROSOFT CORPORATION, OU=MOPR, 
             CN=MICROSOFT WINDOWS",
         "_trusted":"True",
         "_modifyTime":"2015-04-12T20:28:33.000Z",
         "_accessTime":"2015-10-21T10:07:53.000Z",
         "_createTime":"2015-10-21T10:07:53.000Z"
      },
      "target":{  
         "fileName":"C:\\DAC\\IEXPLORE.EXE",
         "hostName":"MCAFEE-EUOI3UJK",
         "ipv4":"10.0.0.2",
         "ipv6":"0:0:0:0:0:FFFF:0A00:0002",
         "mac":"",
         "port":0,
         "processName":"IEXPLORE.EXE",
         "protocol":"",
         "userName":"MCAFEE-EUOI3UJK\\Administrator",
         "_name":"IEXPLORE.EXE",
         "_path":"C:\\DAC",
         "_hash":"dd3328a71fa66e20274ed10f7e864d9d",
         "_signed":"True",
         "_signer":"O=MCAFEE, OU=BEAENG, CN=MCAFEE TEST",
         "_trusted":"False",
         "_parentProcessSigned":"True",
         "_parentProcessSigner":"C=US, S=WASHINGTON, L=REDMOND, 
             O=MICROSOFT CORPORATION, OU=MOPR, CN=MICROSOFT WINDOWS",
         "_parentProcessTrusted":"True",
         "_parentProcessName":"CMD.EXE",
         "_parentProcessHash":"5746bd7e255dd6a8afa06f7c42c1ba41",
         "_fileSize":59560,
         "_modifyTime":"2009-11-5T17:23:23.000Z",
         "_accessTime":"2016-12-12T14:48:09.000Z",
         "_createTime":"2016-12-12T14:48:09.000Z"
      }
   }
}
```

The **threat event** information is separated into several distinct sections:

### General Threat Event Information

General information about the threat event, such as the Threat Event message version, and threat event type. 
                    
### Event Properties

A ``dict`` (dictionary) of properties, including sub-members which each contain data about the ``analyzer``, ``entity``, ``files``, ``source``, ``target``, and ``other data`` properties, respectively. 

### Analyzer Properties

A ``dict`` (dictionary) of properties pertaining to the analyzer used for the threat event. 

### Entity Properties

A ``dict`` (dictionary) of properties pertaining to the entity identified for the threat event. 
                    
### Files Properties

A ``dict`` (dictionary) of file members pertaining to the files relevant for the threat event. Each
file member has a list of ``file properties``.
                    
File members may contain one or more ``hash properties`` for the file. 
                    
### Source Properties

A ``dict`` (dictionary) of properties pertaining to the source identified for the threat event. 
                    
### Target Properties

A ``dict`` (dictionary) of properties pertaining to the source identified for the threat event.
                    
### Other Data Properties

A ``dict`` (dictionary) of properties pertaining to the source identified for the threat event. The                   data in these properties can be provided by the threat event sender as one or more of the following:
* A single value 
    * e.g. ``"apiName"``:"send"
* A ``dict`` of multiple values of a single property type 
    * e.g. ``"listOfSourceIPV4"``:"10.0.0.1, 10.0.0.2, 10.0.0.3, 10.0.0.3"
* A ``set`` of multiple distinct values of a single property type
    * e.g. ``"setOfSourceIPV4"``:"10.0.0.1, 10.0.0.2, 10.0.0.3"
* A count of the distinct values of a single property type 
    * e.g. ``"distinctCountOfSourceHostName"``:"3"

