Welcome to the vigil-splunk-parser wiki!

## Overview

This page is all about Savvius Vigil Universal Parser, all of its parts, and how it works. It is based on Logstash and uses the Splunk as an example .

Using Logstash as the parser to convert IDS events into Vigil Events allows virtually anybody to implement support for new parsers outside of the Vigil core without having to build a new release of Vigil.

## Architecture

Here is the flow of events through the components:

Snort -> Splunk -> Python search.py -> file1 -> Logstash -> Syslog -> Vigil

## Components

The components consist of a listener and a parser. The listener is getting events from the SIEM, and the parser is re-formatting them for Vigil.

### Listener

To get events into Vigil most IDS systems will send the events via syslog. However, SIEMs like Splunk do not have this capability. Instead they require a program that polls the events. For Splunk, there is a python program called search.py that uses the Splunk REST-API to get events from Splunk, parse them, and write them to a log that sends the events to Vigil via rsyslog. Because Splunk is a SIEM, we have to write a listener for it as well.

Splunk does have a mechanism to extract the fields into a Common Data Model, and a REST-API to get those fields for each event, and sample scripts to do this in numerous languages. One of the languages is Python, and one of the example scripts is called search.py. search.py allows us to get the transformed events for a range of time, but it only does it once. To keep doing this at 1 minute intervals, a wrapper script was written. It is described below.

### Logstash

Logstash is the L in the ELK stack. Logstash is what we are using for parsing the events from either the IDS or SIEM listener into the vigil json common format.

Logstash can monitor log files, extract events from them, and feed them through user defined transformations, usually in the form of regular expressions, and output the result to something like syslog, or a file.

To provide the ability for anyone to create parsers for Vigil, and to promote sharing of parsers, Savvius has chosen the open source project Logstash as the engine for the parsers. Logstash is basically the glue between the raw events and Vigil. It gives us a place and a standard way of parsing the raw events and formatting them into the Vigil format.

Now having said that, Logstash is not the silver bullet. Sometimes there will be things Logstash is not good at, that need to be done in the listener. This was the case with Splunk timestamps. Logstash could not convert a timestamp from one format to another, at least not easily, so the conversion was done inline in the Splunk search query.

### Logstash Pros

*Logstash is used by 30% of the market, and growing.
*Logstash is free and open source. However, it is supported elastic.co, who is driving it forward as part of ELK.
*Logstash parsing and data extraction is based on grok regex. No code, not even scripts. So, anybody can write a parser for Vigil using Logstash.
*Logstash supports Grok, which is a layer on regex, providing over 120 high level substitutions
*Logstash is part of ELK, and we are planning to support ELK on Insight 2.0
*No code development necessary. Just config files with regex.
*There are many web based visual grok regex builders and debuggers

[http://grokconstructor.appspot.com/do/match http://grokconstructor.appspot.com/do/match]

### Logstash Cons

*Logstash requires Java.
*Java is interpreted, not compiled. It may be slower than C code.
*Java may have security vulnerabilities now, and in the future. [[https://www.elastic.co/community/security https://www.elastic.co/community/security] [https://www.elastic.co/community/security https://www.elastic.co/community/security]
*Some companies may not allow Java based products to run on their networks.

### Vigil Common Format

Savvius Vigil defines a vigil common format that all events should be written to. 

#### vigil common json format

The is the new vigil common json format:
<pre>{
"time_utc": 1464728400,
"time_local": "May 31 14:00:20",
"sig_gid": 1,
"sig_sid": 1600001,
"sig_rev": 1,
"sig_str": "privilege escalation attempt",
"classification": "attempted hijack",
"severity": 3,
"protocol": "",
"ip_src_combo": "",
"ip_src_address": "192.168.0.0",
"ip_src_port": 31,
"ip_dst_combo": "192.168.0.0&nbsp;: 0",
"ip_dst_address": "",
"ip_dst_port": 0,
"source_type": "arcsight",
"ip_ids_combo": "",
"ip_ids_address": "192.168.0.0",
"ip_ids_port": 0
}

NOTES:
field ordering is not important

The first occurrence of an opening brace character '{' will be considered the start of json
The last occurrence of a closing brace character '}' will be considered the end of json

time_str > time_utc    ie, time_str will be used unless empty or missing

sig_gid, sig_sid,  sig_rev are optional

protocol should not be assumed to be ipprotcol, some ids use non-standard names like "ip-tcp"
if a number is specified, it is assumed to be an iana assigned protocol number
see: http://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml

the ip_NNN_combo should be used whenever a raw format specifies and address as {ipv4 or ipv6 : port}
grok does not do ipv6 : port properly, so specify the combo and let vigil handle it

source_type must be one of parser_names_map values from //src/omni/remotesecurityeventsplugin/src/syslog_parser_common.cpp

example:
May 31 19:25:37 [--] vigil-common { "source_type": "IBM QRadar", "time_utc": "", "time_local": "May 31 14:00:20", "sig_gid": 1, "sig_sid": 1600001, "sig_rev": 1, "sig_str": "privilege escalation attempt", "classification": "attempted hijack", "severity": 3, "protocol": "17", "ip_src_combo": "", "ip_src_address": "192.168.0.0", "ip_src_port": 31, "ip_dst_combo": "192.168.0.0 : 0", "ip_dst_address": "", "ip_dst_port": 0, "ip_ids_combo": "", "ip_ids_address": "192.168.0.0", "ip_ids_port": 0 }
</pre>

## Splunk to Vigil Parser

This parser consists of the following components:

*splunk2csv.sh - a simple shell script to run splunk2csv.py with all of the parameters.
*splunk2csv.py - A python script that calls search.py every minute.
*search.py - A python script from the splunk python sdk that gets the events for the range of time specified.
*csv2vigil.conf - Logstash config file to read csv and format into vigil-common json format.

### splunk2cvs.sh

This script specifies the search, converting the time format along the way, outputting a row of all the fields, in csv, and redirecting it to /var/log/auth.log
<pre>python splunk2csv.py "search sourcetype=snort | convert timeformat=\"%b %d %H:%M:%S\" ctime(_time) AS c_time | table c_time, sourcetype, generator_id, signature, signature_rev, name, classification, priority, proto, src_ip, src_port, dest_ip, dest_port | sort time" --output_mode="csv" > /var/log/splunk2csv.log
</pre>

### splunk2csv.py

This is a wrapper python script called which goes into a loop calling search.py every 10 seconds. splunk2csv.py tracks the time, and tries to take into account the amount of time the call to search.py took.
<pre>import sys, os, time
import search
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from time import sleep

from splunklib.binding import HTTPError
import splunklib.client as client

interval = 10
current_time = time.time()
earliest_time = current_time - interval

while True:
    earliest_time_arg = "--earliest_time=\"" + time.strftime("%m/%d/%Y:%H:%M:%S", time.localtime(earliest_time )) + "\""
    latest_time_arg = "--latest_time=\"" + time.strftime("%m/%d/%Y:%H:%M:%S", time.localtime(current_time )) + "\""
    time_format_arg = "--time_format=\"" + "%m/%d/%Y:%H:%M:%S\""
    argv2 = sys.argv
    argv2.append(time_format_arg)
    argv2.append(earliest_time_arg)
    argv2.append(latest_time_arg)

    # call search
    search.main(argv2[1:])

    new_time = time.time()
    run_time = new_time - current_time
    this_interval = 0
    if (run_time < interval):
        this_interval = interval - run_time
    time.sleep( this_interval )
    earliest_time = current_time + 1
    current_time = time.time()
</pre>

### search.py

This script is installed with Splunk Python SDK

### csv2vigil.conf

Unfortunately this logstash config is a two stage process. The first stage writes the events to a file in the json format with single quotes. The seconds stage writes the events with double quotes. Not happy about this, but it works.
<pre>input {
  file {
    path => "/var/log/splunk2csv.log"
    start_position => "beginning"
    tags => ["phase1"]
  }
  file {
    path => "/var/log/splunk2csv2.log"
    start_position => "beginning"
    tags => ["phase2"]
  }
}

filter {
  if "phase1" in [tags] {
    grok {
      match => { "message" => "^\"%{SYSLOGTIMESTAMP:logtimestamp}\",%{DATA:sourcetype},%{INT:gid},%{INT:sid},%{INT:rid},\"%{DATA:alert}\",\"%{DATA:classification}\",%{INT:priority},%{DATA:protocol},\"%{IPV4:SrcIp}\",%{INT:SrcPort},\"%{IPV4:DstIp}\",%{INT:DstPort}" }
    }
    date {
      locale => "en"
      match => ["logtimestamp", "MMM dd HH:mm:ss"]
      target => "@timestamp"
    }
  }
  if "phase2" in [tags] {
    grok {
      match => { "message" => "%{GREEDYDATA:other}" }
    }
    mutate { gsub => ['other', "'", '"'] }
  }
}

output {
  if "_grokparsefailure" not in [tags] {
    if "phase1" in [tags] {
      file {
        path => "/var/log/splunk2csv2.log"
        message_format => "%{logtimestamp} [--] vigil-common {'source_type': '%{sourcetype}', 'time_utc': '','time_local': '%{logtimestamp}','sig_gid': %{gid},'sig_sid': %{sid},'sig_rev': %{rid},'sig_str': '%{alert}','classification': '%{classification}','severity': %{priority},'protocol': '%{protocol}','ip_src_combo': '','ip_src_address': '%{SrcIp}','ip_src_port': %{SrcPort},'ip_dst_combo': '','ip_dst_address': '%{DstIp}','ip_dst_port': %{DstPort},'source_type': '%{sourcetype}', 'ip_ids_combo': '','ip_ids_address': '%{host}','ip_ids_port': 0}"
      }
    }
    if "phase2" in [tags] {
      file {
        path => "/var/log/auth.log"
        message_format => "%{other}"
      }
    }
  }
}
</pre>

## Installation Instructions

Caution: Installing all of this stuff is non-trivial. It requires three machines: a snort machine, a splunk machine, and a vigil machine. It could all be put on the same machine, but in real-life they will most likely be separate.

### Logstash Installation

Here are the steps for installing Logstash on the Vigil machine.

### Enable Persist

First, it is important to enable PERSIST in /boot/grub/menu.lst. This is done by adding PERSIST to the end of the kernel line.

After making this change, you must be reboot before installing other software.
<pre>default=0
timeout=5
hiddenmenu
splashimage=(hd0,0)/boot/grub/splash.xpm.gz
title Savvius Vigil 2.0.0 (2.0.0-27-v2)
        root (hd0,0)
        kernel /boot/vmlinuz-vigil-2.0.0-27-v2 root=LABEL=BOOT module=vigil-2.0.0-27-v2 boot=live ip=frommedia \
          live-config=hostname,locales,openssh-server live-media-path=images nofastboot noeject quickreboot silent \
          biosdevname=0 bootdegraded=true PERSIST
        initrd /boot/initrd-vigil-2.0.0-27-v2
</pre>

### Install Java

<pre>apt-get install software-properties-common
add-apt-repository -y ppa:webupd8team/java
apt-get update
apt-get -y install oracle-java8-installer
</pre>

### Install Logstash 

<pre>echo 'deb http://packages.elastic.co/logstash/2.2/debian stable main' | sudo tee /etc/apt/sources.list.d/logstash-2.2.x.list
apt-get update
apt-get install logstash
/opt/logstash/bin/plugin install logstash-output-syslog
</pre>

### Run Logstash 

Logstash can be run at the command line. It can also be configured to run as a service.
<pre>/opt/logstash/bin/logstash -f /etc/logstash/conf.d/csv2vigil.conf
</pre>

### Install Splunk Python SDK 

Download the Python SDK from here: [http://dev.splunk.com/python http://dev.splunk.com/python]

Put the file into the /opt folder and untar it.

Vigil already has python, so that's good.

Create a file in your home directory ~
<pre>vi ~/.splunkrc
</pre>

Copy the following to the .splunkrc file, and change the host to the IP address of the splunk machine.
<pre># Splunk host (default: localhost)
host=10.4.2.159
# Splunk admin port (default: 8089)
port=8089
# Splunk username
username=admin
# Splunk password
password=changeme
# Access scheme (default: https)
scheme=https
# Your version of Splunk (default: 5.0)
version=5.0
</pre>

On the Splunk machine, make sure that allowRemoteLogin=always is set in /opt/splunk/etc/system/defaults/server.conf<br/><br/# # >To run the stail.py program:
<pre>sudo python /opt/splunk-sdk-python-1.5.0/examples/stail.py "search sourcetype=snort" > /var/log/stail.log
</pre>
